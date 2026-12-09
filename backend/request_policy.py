"""Authenticate API requests and bound work before entering route handlers."""
from __future__ import annotations

import asyncio
import hmac
import logging
import threading
import time
import uuid

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

log = logging.getLogger(__name__)
MAX_BODY_BYTES = 1024 * 1024


class RequestPolicy:
    def __init__(self, app: ASGIApp, access_token: str) -> None:
        self.app = app
        self.token = access_token.encode()
        self.mutations = threading.BoundedSemaphore(4)
        self.exports = threading.BoundedSemaphore(2)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = uuid.uuid4().hex
        scope.setdefault("state", {})["request_id"] = request_id
        method = scope["method"]
        path = scope["path"]
        start = time.monotonic()
        status = 500
        response_started = False

        async def send_response(message: Message) -> None:
            nonlocal status, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status = message["status"]
                headers = MutableHeaders(scope=message)
                headers["X-Request-ID"] = request_id
                headers["Cache-Control"] = "no-store"
                headers["Referrer-Policy"] = "no-referrer"
                headers["X-Content-Type-Options"] = "nosniff"
            await send(message)

        async def reject(code: int, message: str, headers: dict[str, str] | None = None) -> None:
            response = JSONResponse({"detail": message, "requestId": request_id}, status_code=code, headers=headers)
            await response(scope, receive, send_response)

        acquired = None
        try:
            if path != "/api/health" and self.token:
                headers = Headers(scope=scope)
                scheme, _, supplied = headers.get("authorization", "").partition(" ")
                if scheme.lower() != "bearer" or not hmac.compare_digest(self.token, supplied.encode()):
                    await reject(401, "Workspace access key required.", {"WWW-Authenticate": "Bearer"})
                    return
            budget = self.exports if method in {"GET", "HEAD"} and "/reports/" in path else None
            if method in {"POST", "DELETE"}:
                budget = self.mutations
            if budget:
                if not budget.acquire(blocking=False):
                    await reject(429, "The server is handling other requests. Try again in a moment.", {"Retry-After": "5"})
                    return
                acquired = budget
            if method in {"POST", "DELETE"}:
                body = bytearray()
                deadline = time.monotonic() + 10
                while True:
                    try:
                        message = await asyncio.wait_for(receive(), timeout=max(0, deadline - time.monotonic()))
                    except asyncio.TimeoutError:
                        await reject(408, "Request body timed out.")
                        return
                    if message["type"] == "http.disconnect":
                        return
                    chunk = message.get("body", b"")
                    if len(body) + len(chunk) > MAX_BODY_BYTES:
                        await reject(413, "Request exceeds the 1 MiB limit.")
                        return
                    body.extend(chunk)
                    if not message.get("more_body"):
                        break
                original_receive = receive

                async def replay() -> Message:
                    nonlocal payload
                    if payload is None:
                        return await original_receive()
                    message = {"type": "http.request", "body": payload, "more_body": False}
                    payload = None
                    return message

                payload: bytes | None = bytes(body)
                body.clear()
                receive = replay
            await self.app(scope, receive, send_response)
        except Exception as error:
            log.error("request_id=%s error_type=%s", request_id, type(error).__name__)
            if response_started:
                raise
            await reject(500, "The server could not complete the request.")
        finally:
            if acquired:
                acquired.release()
            route = scope.get("route")
            log.info("request_id=%s method=%s route=%s status=%d duration_ms=%.0f",
                     request_id, method, getattr(route, "path", "unmatched"), status, (time.monotonic() - start) * 1000)
