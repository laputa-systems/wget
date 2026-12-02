/* SSL support via libcurl's Rustls backend.
   Copyright (C) 2026 Free Software Foundation, Inc.

This file is part of GNU Wget.

GNU Wget is free software; you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation; either version 3 of the License, or
(at your option) any later version.

GNU Wget is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License along
with Wget.  If not, see <http://www.gnu.org/licenses/>.  */

#include "wget.h"

#include <curl/curl.h>
#include <curl/urlapi.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "connect.h"
#include "host.h"
#include "ptimer.h"
#include "ssl.h"
#include "utils.h"

struct curl_transport_context
{
  CURL *easy;
  CURLU *url_handle;
  struct curl_slist *resolve;
  char *url;
  char *hostname;
  int port;
  int fd;
  curl_socket_t curl_fd;
  unsigned int open_count;
  int verify_failed;
  CURLcode last_error;
  int last_errno;
  char peekbuf[512];
  size_t peeklen;
};

static bool curl_initialized;
static CURLSH *ssl_session_share;
static struct transport_implementation curl_transport;

static bool
curl_setopt (struct curl_transport_context *ctx, CURLoption option,
             long value, const char *name)
{
  CURLcode code = curl_easy_setopt (ctx->easy, option, value);
  if (code == CURLE_OK)
    return true;

  logprintf (LOG_NOTQUIET, _("libcurl: cannot set %s: %s\n"),
             name, curl_easy_strerror (code));
  ctx->last_error = code;
  return false;
}

static bool
curl_setopt_string (struct curl_transport_context *ctx, CURLoption option,
                    const char *value, const char *name)
{
  CURLcode code = curl_easy_setopt (ctx->easy, option, value);
  if (code == CURLE_OK)
    return true;

  logprintf (LOG_NOTQUIET, _("libcurl: cannot set %s: %s\n"),
             name, curl_easy_strerror (code));
  ctx->last_error = code;
  return false;
}

static curl_socket_t
curl_open_connected_socket (void *opaque, curlsocktype purpose,
                            struct curl_sockaddr *address)
{
  struct curl_transport_context *ctx = opaque;
  struct sockaddr_storage peer;
  socklen_t peer_len = sizeof peer;

  if (purpose != CURLSOCKTYPE_IPCXN || ctx->open_count++ != 0
      || getpeername (ctx->fd, (struct sockaddr *) &peer, &peer_len) < 0
      || address->family != peer.ss_family)
    return CURL_SOCKET_BAD;

  ctx->curl_fd = dup (ctx->fd);
  if (ctx->curl_fd != CURL_SOCKET_BAD
      && fcntl (ctx->curl_fd, F_SETFD, FD_CLOEXEC) < 0)
    {
      close (ctx->curl_fd);
      ctx->curl_fd = CURL_SOCKET_BAD;
    }
  return ctx->curl_fd;
}

static int
curl_mark_connected_socket (void *opaque, curl_socket_t sockfd,
                            curlsocktype purpose)
{
  struct curl_transport_context *ctx = opaque;

  if (purpose != CURLSOCKTYPE_IPCXN || sockfd != ctx->curl_fd)
    return CURL_SOCKOPT_ERROR;

  return CURL_SOCKOPT_ALREADY_CONNECTED;
}

static bool
curl_build_url_and_resolve (struct curl_transport_context *ctx,
                            const char *hostname, int port)
{
  struct sockaddr_storage peer;
  socklen_t peer_len = sizeof peer;
  char numeric_host[NI_MAXHOST];
  char port_text[16];
  char *resolve_entry;
  size_t resolve_size;
  CURLUcode url_code;

  ctx->url_handle = curl_url ();
  if (!ctx->url_handle)
    {
      logputs (LOG_NOTQUIET, _("libcurl: cannot allocate a URL handle.\n"));
      return false;
    }

  snprintf (port_text, sizeof port_text, "%d", port);
  url_code = curl_url_set (ctx->url_handle, CURLUPART_SCHEME, "https", 0);
  if (url_code == CURLUE_OK)
    url_code = curl_url_set (ctx->url_handle, CURLUPART_HOST, hostname, 0);
  if (url_code == CURLUE_OK)
    url_code = curl_url_set (ctx->url_handle, CURLUPART_PORT, port_text, 0);
  if (url_code == CURLUE_OK)
    url_code = curl_url_set (ctx->url_handle, CURLUPART_PATH, "/", 0);
  if (url_code == CURLUE_OK)
    url_code = curl_url_get (ctx->url_handle, CURLUPART_URL, &ctx->url, 0);
  if (url_code != CURLUE_OK)
    {
      logprintf (LOG_NOTQUIET, _("libcurl: cannot construct TLS URL for %s: %s\n"),
                 hostname, curl_url_strerror (url_code));
      return false;
    }

  /* Keep libcurl away from resolver, proxy environment, and credentials.
     The Wget socket is already connected, including any completed proxy
     tunnel. This resolve entry only supplies libcurl's URL bookkeeping. */
  if (is_valid_ip_address (hostname))
    return true;

  if (getpeername (ctx->fd, (struct sockaddr *) &peer, &peer_len) < 0
      || getnameinfo ((struct sockaddr *) &peer, peer_len, numeric_host,
                      sizeof numeric_host, NULL, 0, NI_NUMERICHOST) != 0)
    {
      logprintf (LOG_NOTQUIET,
                 _("libcurl: cannot identify the connected peer for %s.\n"),
                 hostname);
      return false;
    }

  resolve_size = strlen (hostname) + strlen (numeric_host) + 64;
  resolve_entry = xmalloc (resolve_size);
  if (peer.ss_family == AF_INET6)
    snprintf (resolve_entry, resolve_size, "%s:%d:[%s]",
              hostname, port, numeric_host);
  else if (peer.ss_family == AF_INET)
    snprintf (resolve_entry, resolve_size, "%s:%d:%s",
              hostname, port, numeric_host);
  else
    {
      xfree (resolve_entry);
      logprintf (LOG_NOTQUIET,
                 _("libcurl: unsupported connected address family for %s.\n"),
                 hostname);
      return false;
    }

  ctx->resolve = curl_slist_append (NULL, resolve_entry);
  xfree (resolve_entry);
  if (!ctx->resolve)
    {
      logputs (LOG_NOTQUIET, _("libcurl: cannot allocate resolver override.\n"));
      return false;
    }

  return true;
}

static bool
curl_configure_tls (struct curl_transport_context *ctx)
{
  long ssl_version = CURL_SSLVERSION_DEFAULT;
  const char *certificate = opt.cert_file;
  const char *private_key = opt.private_key;
  enum keyfile_type certificate_type = opt.cert_type;
  enum keyfile_type private_key_type = opt.private_key_type;

  if (opt.tls_ciphers_string)
    {
      logputs (LOG_NOTQUIET,
               _("libcurl's Rustls backend cannot represent Wget's TLS priority string; refusing to ignore --ciphers.\n"));
      return false;
    }

  switch (opt.secure_protocol)
    {
    case secure_protocol_auto:
      ssl_version = CURL_SSLVERSION_DEFAULT;
      break;
    case secure_protocol_tlsv1:
      ssl_version = CURL_SSLVERSION_TLSv1_0;
      break;
    case secure_protocol_tlsv1_1:
      ssl_version = CURL_SSLVERSION_TLSv1_1;
      break;
    case secure_protocol_tlsv1_2:
      ssl_version = CURL_SSLVERSION_TLSv1_2;
      break;
    case secure_protocol_tlsv1_3:
      ssl_version = CURL_SSLVERSION_TLSv1_3 | CURL_SSLVERSION_MAX_TLSv1_3;
      break;
    case secure_protocol_sslv2:
    case secure_protocol_sslv3:
      logputs (LOG_NOTQUIET,
               _("libcurl's Rustls backend does not support SSLv2 or SSLv3.\n"));
      return false;
    case secure_protocol_pfs:
      logputs (LOG_NOTQUIET,
               _("libcurl's Rustls backend cannot represent Wget's PFS priority; refusing to weaken the requested TLS policy.\n"));
      return false;
    default:
      logputs (LOG_NOTQUIET, _("libcurl: unsupported TLS protocol selection.\n"));
      return false;
    }

  if (!curl_setopt (ctx, CURLOPT_SSLVERSION, ssl_version, "TLS version")
      || !curl_setopt (ctx, CURLOPT_SSL_VERIFYPEER,
                       opt.check_cert == CHECK_CERT_ON ? 1L : 0L,
                       "peer verification")
      || !curl_setopt (ctx, CURLOPT_SSL_VERIFYHOST,
                       opt.check_cert == CHECK_CERT_ON ? 2L : 0L,
                       "hostname verification")
      || !curl_setopt (ctx, CURLOPT_SSL_SESSIONID_CACHE, 1L,
                       "TLS session cache")
      || !curl_setopt (ctx, CURLOPT_CONNECT_ONLY, 1L, "connect-only mode")
      || !curl_setopt (ctx, CURLOPT_NOSIGNAL, 1L, "signal handling")
      || !curl_setopt (ctx, CURLOPT_NETRC, (long) CURL_NETRC_IGNORED,
                       "netrc handling")
      || !curl_setopt (ctx, CURLOPT_FOLLOWLOCATION, 0L, "redirect handling")
      || !curl_setopt_string (ctx, CURLOPT_PROXY, "", "proxy")
      || !curl_setopt_string (ctx, CURLOPT_NOPROXY, "*", "proxy bypass"))
    return false;

  /* The callback options are function and pointer types, not long/string
     options. Keep these separate so their types remain checked by curl.h. */
  {
    CURLcode code;
    code = curl_easy_setopt (ctx->easy, CURLOPT_OPENSOCKETFUNCTION,
                             curl_open_connected_socket);
    if (code == CURLE_OK)
      code = curl_easy_setopt (ctx->easy, CURLOPT_OPENSOCKETDATA, ctx);
    if (code == CURLE_OK)
      code = curl_easy_setopt (ctx->easy, CURLOPT_SOCKOPTFUNCTION,
                               curl_mark_connected_socket);
    if (code == CURLE_OK)
      code = curl_easy_setopt (ctx->easy, CURLOPT_SOCKOPTDATA, ctx);
    if (code != CURLE_OK)
      {
        logprintf (LOG_NOTQUIET, _("libcurl: cannot configure connected socket callbacks: %s\n"),
                   curl_easy_strerror (code));
        ctx->last_error = code;
        return false;
      }
  }

  if (opt.read_timeout > 0)
    {
      double timeout_ms = opt.read_timeout * 1000.0;
      long timeout = timeout_ms > (double) LONG_MAX ? LONG_MAX : (long) timeout_ms;
      if (!curl_setopt (ctx, CURLOPT_TIMEOUT_MS, timeout, "TLS handshake timeout"))
        return false;
    }

  if (!curl_setopt_string (ctx, CURLOPT_URL, ctx->url, "TLS URL"))
    return false;
  if (ctx->resolve)
    {
      CURLcode code = curl_easy_setopt (ctx->easy, CURLOPT_RESOLVE,
                                        ctx->resolve);
      if (code != CURLE_OK)
        {
          logprintf (LOG_NOTQUIET,
                     _("libcurl: cannot set resolver override: %s\n"),
                     curl_easy_strerror (code));
          ctx->last_error = code;
          return false;
        }
    }

  if (opt.ca_cert
      && !curl_setopt_string (ctx, CURLOPT_CAINFO, opt.ca_cert, "CA file"))
    return false;
  if (opt.ca_directory
      && !curl_setopt_string (ctx, CURLOPT_CAPATH, opt.ca_directory, "CA directory"))
    return false;
  if (opt.crl_file
      && !curl_setopt_string (ctx, CURLOPT_CRLFILE, opt.crl_file, "CRL file"))
    return false;
  if (opt.pinnedpubkey
      && !curl_setopt_string (ctx, CURLOPT_PINNEDPUBLICKEY, opt.pinnedpubkey,
                              "pinned public key"))
    return false;

  /* Match GnuTLS's default of using the supplied file for both halves when
     only a client certificate or private key was specified. */
  if (!certificate && private_key)
    {
      certificate = private_key;
      certificate_type = private_key_type;
    }
  if (certificate && !private_key)
    {
      private_key = certificate;
      private_key_type = certificate_type;
    }
  if (certificate
      && (!curl_setopt_string (ctx, CURLOPT_SSLCERT, certificate,
                               "client certificate")
          || !curl_setopt_string (ctx, CURLOPT_SSLCERTTYPE,
                                  certificate_type == keyfile_asn1 ? "DER" : "PEM",
                                  "client certificate type")))
    return false;
  if (private_key
      && (!curl_setopt_string (ctx, CURLOPT_SSLKEY, private_key, "client key")
          || !curl_setopt_string (ctx, CURLOPT_SSLKEYTYPE,
                                  private_key_type == keyfile_asn1 ? "DER" : "PEM",
                                  "client key type")))
    return false;
  if (opt.passwd
      && !curl_setopt_string (ctx, CURLOPT_KEYPASSWD, opt.passwd,
                              "client key password"))
    return false;

  if (ssl_session_share)
    {
      CURLcode code = curl_easy_setopt (ctx->easy, CURLOPT_SHARE,
                                        ssl_session_share);
      if (code != CURLE_OK)
        {
          logprintf (LOG_NOTQUIET, _("libcurl: cannot attach TLS session cache: %s\n"),
                     curl_easy_strerror (code));
          ctx->last_error = code;
          return false;
        }
    }
  return true;
}

bool
ssl_init (void)
{
  const curl_version_info_data *version;
  CURLSHcode share_code;

  if (curl_initialized)
    return true;

  if (opt.tls_ciphers_string)
    {
      logputs (LOG_NOTQUIET,
               _("libcurl's Rustls backend cannot represent Wget's TLS priority string; refusing to ignore --ciphers.\n"));
      return false;
    }
  if (opt.secure_protocol == secure_protocol_sslv2
      || opt.secure_protocol == secure_protocol_sslv3
      || opt.secure_protocol == secure_protocol_pfs)
    {
      logputs (LOG_NOTQUIET,
               _("The selected secure protocol cannot be represented by libcurl's Rustls backend.\n"));
      return false;
    }

  if (curl_global_init (CURL_GLOBAL_DEFAULT) != CURLE_OK)
    {
      logputs (LOG_NOTQUIET, _("libcurl global initialization failed.\n"));
      return false;
    }

  version = curl_version_info (CURLVERSION_NOW);
  if (!version || !version->ssl_version
      || !strstr (version->ssl_version, "rustls-ffi/")
      || !strstr (version->ssl_version, "graviola"))
    {
      logprintf (LOG_NOTQUIET,
                 _("The libcurl TLS backend is not the qualified Graviola Rustls backend (reported: %s).\n"),
                 version && version->ssl_version ? version->ssl_version : "none");
      curl_global_cleanup ();
      return false;
    }

  ssl_session_share = curl_share_init ();
  if (!ssl_session_share)
    {
      curl_global_cleanup ();
      logputs (LOG_NOTQUIET, _("libcurl TLS session cache initialization failed.\n"));
      return false;
    }
  share_code = curl_share_setopt (ssl_session_share, CURLSHOPT_SHARE,
                                  CURL_LOCK_DATA_SSL_SESSION);
  if (share_code != CURLSHE_OK)
    {
      logprintf (LOG_NOTQUIET, _("libcurl cannot share TLS sessions: %s\n"),
                 curl_share_strerror (share_code));
      curl_share_cleanup (ssl_session_share);
      ssl_session_share = NULL;
      curl_global_cleanup ();
      return false;
    }

  curl_initialized = true;
  return true;
}

void
ssl_cleanup (void)
{
  if (!curl_initialized)
    return;

  if (ssl_session_share)
    curl_share_cleanup (ssl_session_share);
  ssl_session_share = NULL;
  curl_global_cleanup ();
  curl_initialized = false;
}

bool
ssl_connect_wget (int fd, const char *hostname, int port,
                  int *continue_session)
{
  struct curl_transport_context *ctx;
  CURLcode code;
  long verify_result = 0;

  if (!curl_initialized && !ssl_init ())
    return false;

  if (continue_session && *continue_session >= 0
      && (!fd_transport_context (*continue_session)
          || strcmp (((struct curl_transport_context *)
                      fd_transport_context (*continue_session))->hostname,
                     hostname) != 0
          || ((struct curl_transport_context *)
              fd_transport_context (*continue_session))->port != port))
    {
      logputs (LOG_NOTQUIET,
               _("libcurl cannot resume FTPS without the original control-channel session.\n"));
      return false;
    }

  ctx = xnew0 (struct curl_transport_context);
  ctx->fd = fd;
  ctx->curl_fd = CURL_SOCKET_BAD;
  ctx->last_error = CURLE_OK;
  ctx->hostname = xstrdup (hostname);
  ctx->port = port;
  ctx->easy = curl_easy_init ();
  if (!ctx->easy
      || !curl_build_url_and_resolve (ctx, hostname, port)
      || !curl_configure_tls (ctx))
    goto err;

  code = curl_easy_perform (ctx->easy);
  if (code != CURLE_OK)
    {
      curl_easy_getinfo (ctx->easy, CURLINFO_SSL_VERIFYRESULT, &verify_result);
      if (code == CURLE_PEER_FAILED_VERIFICATION
          || code == CURLE_SSL_PINNEDPUBKEYNOTMATCH
          || (opt.check_cert == CHECK_CERT_ON && verify_result != 0))
        {
          ctx->verify_failed = 1;
          ctx->last_error = code;
        }
      else
        {
          logprintf (LOG_NOTQUIET, _("libcurl TLS handshake failed: %s\n"),
                     curl_easy_strerror (code));
          ctx->last_error = code;
          goto err;
        }
    }

  if (ctx->open_count != 1 || ctx->curl_fd == CURL_SOCKET_BAD)
    {
      logputs (LOG_NOTQUIET,
               _("libcurl did not use exactly one duplicate of Wget's connected socket.\n"));
      goto err;
    }

  fd_register_transport (fd, &curl_transport, ctx);
  return true;

err:
  if (ctx->easy)
    curl_easy_cleanup (ctx->easy);
  if (ctx->resolve)
    curl_slist_free_all (ctx->resolve);
  if (ctx->url_handle)
    curl_url_cleanup (ctx->url_handle);
  if (ctx->url)
    curl_free (ctx->url);
  xfree (ctx->hostname);
  xfree (ctx);
  return false;
}

bool
ssl_check_certificate (int fd, const char *hostname _GL_UNUSED)
{
  struct curl_transport_context *ctx = fd_transport_context (fd);

  if (ctx && ctx->verify_failed)
    {
      logprintf (LOG_NOTQUIET, _("libcurl certificate verification failed: %s\n"),
                 curl_easy_strerror (ctx->last_error));
      return false;
    }
  return true;
}

static int
curl_wait (int fd, double timeout, int wait_for)
{
  int result;
  double remaining;
  struct ptimer *timer = NULL;

  if (timeout == -1)
    timeout = opt.read_timeout;
  if (timeout == 0)
    {
      struct pollfd pfd;
      int events = 0;
      pfd.fd = fd;
      pfd.revents = 0;
      if (wait_for & WAIT_FOR_READ)
        events |= POLLIN;
      if (wait_for & WAIT_FOR_WRITE)
        events |= POLLOUT;
      pfd.events = events;
      do
        result = poll (&pfd, 1, -1);
      while (result < 0 && errno == EINTR);
      return result;
    }

  timer = ptimer_new ();
  if (!timer)
    return -1;
  remaining = timeout;
  do
    {
      result = select_fd (fd, remaining, wait_for);
      if (result != 0)
        break;
      remaining = timeout - ptimer_measure (timer);
    }
  while (remaining > 0);
  ptimer_destroy (timer);
  if (result == 0)
    errno = ETIMEDOUT;
  return result;
}

static int
curl_recv_into (struct curl_transport_context *ctx, char *buffer,
                size_t capacity, double timeout)
{
  struct ptimer *timer = NULL;
  double total_timeout = timeout == -1 ? opt.read_timeout : timeout;
  double remaining = total_timeout;
  size_t received = 0;
  CURLcode code;

  if (total_timeout > 0)
    {
      timer = ptimer_new ();
      if (!timer)
        return -1;
    }
  for (;;)
    {
      code = curl_easy_recv (ctx->easy, buffer, capacity, &received);
      if (code != CURLE_AGAIN)
        break;
      if (total_timeout > 0 && timer)
        remaining = total_timeout - ptimer_measure (timer);
      if (total_timeout > 0 && remaining <= 0)
        {
          errno = ETIMEDOUT;
          ctx->last_errno = errno;
          ctx->last_error = CURLE_AGAIN;
          received = (size_t) -1;
          break;
        }
      if (curl_wait (ctx->fd, total_timeout > 0 ? remaining : 0,
                     WAIT_FOR_READ) <= 0)
        {
          if (errno != ETIMEDOUT)
            errno = EIO;
          ctx->last_errno = errno;
          ctx->last_error = CURLE_AGAIN;
          received = (size_t) -1;
          break;
        }
    }
  if (timer)
    ptimer_destroy (timer);
  if (received == (size_t) -1)
    return -1;
  if (code != CURLE_OK)
    {
      ctx->last_error = code;
      errno = EIO;
      return -1;
    }
  ctx->last_error = CURLE_OK;
  ctx->last_errno = 0;
  return (int) received;
}

static int
curl_read (int fd _GL_UNUSED, char *buffer, int capacity, void *opaque,
           double timeout)
{
  struct curl_transport_context *ctx = opaque;
  size_t copied;

  if (ctx->peeklen)
    {
      copied = MIN ((size_t) capacity, ctx->peeklen);
      memcpy (buffer, ctx->peekbuf, copied);
      ctx->peeklen -= copied;
      if (ctx->peeklen)
        memmove (ctx->peekbuf, ctx->peekbuf + copied, ctx->peeklen);
      return (int) copied;
    }

  return curl_recv_into (ctx, buffer, (size_t) capacity, timeout);
}

static int
curl_write (int fd, char *buffer, int length, void *opaque)
{
  struct curl_transport_context *ctx = opaque;
  struct ptimer *timer = NULL;
  double timeout = opt.read_timeout;
  double remaining = timeout;
  size_t written = 0;
  CURLcode code;
  bool failed = false;

  if (timeout > 0)
    {
      timer = ptimer_new ();
      if (!timer)
        return -1;
    }
  for (;;)
    {
      code = curl_easy_send (ctx->easy, buffer, (size_t) length, &written);
      if (code != CURLE_AGAIN)
        break;
      if (timer)
        remaining = timeout - ptimer_measure (timer);
      if (timer && remaining <= 0)
        {
          errno = ETIMEDOUT;
          ctx->last_errno = errno;
          ctx->last_error = CURLE_AGAIN;
          written = 0;
          failed = true;
          break;
        }
      if (curl_wait (fd, timer ? remaining : 0, WAIT_FOR_WRITE) <= 0)
        {
          if (errno != ETIMEDOUT)
            errno = EIO;
          ctx->last_errno = errno;
          ctx->last_error = CURLE_AGAIN;
          written = 0;
          failed = true;
          break;
        }
    }
  if (timer)
    ptimer_destroy (timer);
  if (failed)
    return -1;
  if (code != CURLE_OK && code != CURLE_AGAIN)
    {
      ctx->last_error = code;
      errno = EIO;
      return -1;
    }
  if (code == CURLE_OK)
    {
      ctx->last_error = CURLE_OK;
      ctx->last_errno = 0;
    }
  return (int) written;
}

static int
curl_poll (int fd, double timeout, int wait_for, void *opaque)
{
  struct curl_transport_context *ctx = opaque;

  if ((wait_for & WAIT_FOR_READ) && ctx->peeklen)
    return 1;
  return curl_wait (fd, timeout, wait_for);
}

static int
curl_peek (int fd _GL_UNUSED, char *buffer, int capacity, void *opaque,
           double timeout)
{
  struct curl_transport_context *ctx = opaque;
  int received;

  if (!ctx->peeklen)
    {
      size_t limit = MIN ((size_t) capacity, sizeof ctx->peekbuf);
      received = curl_recv_into (ctx, ctx->peekbuf, limit, timeout);
      if (received < 0)
        return received;
      ctx->peeklen = (size_t) received;
    }
  received = (int) MIN ((size_t) capacity, ctx->peeklen);
  memcpy (buffer, ctx->peekbuf, (size_t) received);
  return received;
}

static const char *
curl_errstr (int fd _GL_UNUSED, void *opaque)
{
  struct curl_transport_context *ctx = opaque;

  if (ctx->last_errno == ETIMEDOUT || ctx->last_error == CURLE_OK)
    return NULL;
  return curl_easy_strerror (ctx->last_error);
}

static void
curl_close (int fd, void *opaque)
{
  struct curl_transport_context *ctx = opaque;

  if (ctx->easy)
    curl_easy_cleanup (ctx->easy);
  if (ctx->resolve)
    curl_slist_free_all (ctx->resolve);
  if (ctx->url_handle)
    curl_url_cleanup (ctx->url_handle);
  if (ctx->url)
    curl_free (ctx->url);
  xfree (ctx->hostname);
  xfree (ctx);
  close (fd);
}

static struct transport_implementation curl_transport =
{
  curl_read, curl_write, curl_poll, curl_peek, curl_errstr, curl_close
};
