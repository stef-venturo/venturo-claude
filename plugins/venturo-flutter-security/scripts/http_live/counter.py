"""mitmdump addon. Emit only readiness and one marker per scoped request."""
import os

from mitmproxy import http


def running():
    print("READY", flush=True)


def http_connect(flow: http.HTTPFlow):
    if flow.request.host.lower().rstrip(".") == os.environ["VENTURO_HTTP_DOMAIN"]:
        print("CONNECT", flush=True)


def requestheaders(flow: http.HTTPFlow):
    if flow.request.host == "venturo-probe.invalid":
        flow.response = http.Response.make(200, os.environ["VENTURO_PROBE"].encode("ascii"))
        return
    if flow.request.host.lower().rstrip(".") == os.environ["VENTURO_HTTP_DOMAIN"]:
        print("REQUEST", flush=True)


def tls_failed_client(data):
    if (data.context.client.sni or "").lower().rstrip(".") == os.environ["VENTURO_HTTP_DOMAIN"]:
        print("TLS_CLIENT_FAILED", flush=True)
