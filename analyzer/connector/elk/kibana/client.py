"""HTTP client for Kibana data views and saved objects."""
from __future__ import annotations

import json as _json
import ssl
from typing import Any, Optional

from analyzer.connector.elk.kibana.base import (
    KibanaAuthError, KibanaConnectionError, KibanaError,
)


class KibanaClient:
    """Use the standard library HTTP client."""

    def __init__(
        self,
        url: str,
        user: Optional[str] = None,
        password: Optional[str] = None,
        api_key: Optional[str] = None,
        verify_certs: bool = True,
        ca_cert: Optional[str] = None,
        timeout: int = 30,
    ) -> None:
        self.url = url.rstrip("/")
        self.timeout = timeout
        self._user = user
        self._password = password
        self._api_key = api_key
        # Build SSL context
        if verify_certs:
            self._ssl_ctx = ssl.create_default_context(cafile=ca_cert) if ca_cert else ssl.create_default_context()
        else:
            self._ssl_ctx = ssl._create_unverified_context()

    # === Internal HTTP ============================================

    def _request(self, method: str, path: str,
                 body: Optional[dict] = None) -> dict[str, Any]:
        from urllib import request as urlreq
        from urllib.error import HTTPError, URLError

        full_url = f"{self.url}{path}"
        data = _json.dumps(body).encode("utf-8") if body is not None else None
        req = urlreq.Request(full_url, data=data, method=method)
        req.add_header("kbn-xsrf", "true")
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json")
        if self._api_key:
            req.add_header("Authorization", f"ApiKey {self._api_key}")
        elif self._user and self._password:
            import base64
            cred = base64.b64encode(f"{self._user}:{self._password}".encode()).decode()
            req.add_header("Authorization", f"Basic {cred}")

        try:
            with urlreq.urlopen(req, timeout=self.timeout,
                                context=self._ssl_ctx) as resp:
                payload = resp.read().decode("utf-8")
                return _json.loads(payload) if payload else {}
        except HTTPError as e:
            body_txt = ""
            try:
                body_txt = e.read().decode("utf-8")
            except Exception:
                pass
            if e.code in (401, 403):
                raise KibanaAuthError(
                    f"Kibana rejected authentication ({e.code}) : {body_txt[:200]}"
                ) from e
            raise KibanaError(
                f"HTTP {e.code} {method} {path} : {body_txt[:300]}"
            ) from e
        except URLError as e:
            raise KibanaConnectionError(
                f"Could not reach {full_url} : {e.reason}"
            ) from e
        except Exception as e:
            raise KibanaError(f"Unexpected error during {method} {path} : {e}") from e

    # === Public API ===============================================

    def status(self) -> dict[str, Any]:
        """Check Kibana status."""
        return self._request("GET", "/api/status")

    def list_data_views(self) -> list[dict[str, Any]]:
        """List data views."""
        resp = self._request("GET", "/api/data_views")
        return resp.get("data_view", []) or []

    def get_data_view_by_name(self, name: str) -> Optional[dict[str, Any]]:
        for dv in self.list_data_views():
            if dv.get("name") == name:
                return dv
        return None

    def create_data_view(
        self,
        title: str,
        name: Optional[str] = None,
        time_field: str = "@timestamp",
        override: bool = False,
        id: Optional[str] = None,
    ) -> dict[str, Any]:
        """POST /api/data_views/data_view (id optional, lets us pin a stable id)."""
        dv: dict[str, Any] = {
            "title": title,
            "name": name or title,
            "timeFieldName": time_field,
        }
        if id is not None:
            dv["id"] = id
        body = {"override": override, "data_view": dv}
        return self._request("POST", "/api/data_views/data_view", body=body)

    def delete_data_view(self, dv_id: str) -> None:
        self._request("DELETE", f"/api/data_views/data_view/{dv_id}")

    # === Saved objects API (dashboards & co) ======================

    def import_saved_objects(self, ndjson_bytes: bytes,
                              overwrite: bool = True,
                              create_new_copies: bool = False) -> dict[str, Any]:
        """POST /api/saved_objects/_import (multipart/form-data).

        ndjson_bytes : raw NDJSON bytes (one saved object per line).
        Returns Kibana JSON {success, successCount, errors[], warnings[]}.
        """
        from urllib import request as urlreq
        from urllib.error import HTTPError, URLError
        import uuid

        params = []
        if overwrite:
            params.append("overwrite=true")
        if create_new_copies:
            params.append("createNewCopies=true")
        qs = ("?" + "&".join(params)) if params else ""
        full_url = f"{self.url}/api/saved_objects/_import{qs}"

        boundary = f"----memdfir{uuid.uuid4().hex}"
        crlf = b"\r\n"
        body = b"".join([
            f"--{boundary}".encode(), crlf,
            b'Content-Disposition: form-data; name="file"; filename="bundle.ndjson"', crlf,
            b"Content-Type: application/ndjson", crlf, crlf,
            ndjson_bytes,
            crlf,
            f"--{boundary}--".encode(), crlf,
        ])

        req = urlreq.Request(full_url, data=body, method="POST")
        req.add_header("kbn-xsrf", "true")
        req.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
        req.add_header("Accept", "application/json")
        if self._api_key:
            req.add_header("Authorization", f"ApiKey {self._api_key}")
        elif self._user and self._password:
            import base64
            cred = base64.b64encode(f"{self._user}:{self._password}".encode()).decode()
            req.add_header("Authorization", f"Basic {cred}")

        try:
            with urlreq.urlopen(req, timeout=self.timeout, context=self._ssl_ctx) as resp:
                payload = resp.read().decode("utf-8")
                return _json.loads(payload) if payload else {}
        except HTTPError as e:
            body_txt = ""
            try: body_txt = e.read().decode("utf-8")
            except Exception: pass
            if e.code in (401, 403):
                raise KibanaAuthError(f"Kibana rejected authentication ({e.code}) : {body_txt[:200]}") from e
            raise KibanaError(f"HTTP {e.code} _import : {body_txt[:300]}") from e
        except URLError as e:
            raise KibanaConnectionError(f"Could not reach {full_url} : {e.reason}") from e

    def find_saved_objects(self, types: list[str], search: Optional[str] = None,
                           per_page: int = 1000) -> list[dict[str, Any]]:
        """GET /api/saved_objects/_find : list saved objects of given types."""
        from urllib.parse import urlencode
        params = [("per_page", per_page)]
        for t in types:
            params.append(("type", t))
        if search:
            params.append(("search", search))
            params.append(("search_fields", "id"))
        qs = urlencode(params)
        resp = self._request("GET", f"/api/saved_objects/_find?{qs}")
        return resp.get("saved_objects", []) or []

    def delete_saved_object(self, obj_type: str, obj_id: str) -> None:
        """DELETE /api/saved_objects/<type>/<id>."""
        self._request("DELETE", f"/api/saved_objects/{obj_type}/{obj_id}")
