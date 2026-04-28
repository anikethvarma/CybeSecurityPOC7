from typing import Dict, Any

class AnomalyScorer:
    def __init__(self, request_burst: int = 60, error_burst: int = 25):
        self.request_burst = request_burst
        self.error_burst = error_burst
        self.ip_counts = {}
        self.ip_errors = {}
        self.url_counts = {}

    def reset(self):
        self.ip_counts = {}
        self.ip_errors = {}
        self.url_counts = {}

    def score(self, event: Dict[str, Any]) -> Dict[str, Any]:
        ip = event.get("source_ip") or event.get("client_ip") or "unknown"
        url = event.get("url") or "/"
        method = (event.get("method") or "").upper()
        status = int(event.get("status") or 0)

        self.ip_counts[ip] = self.ip_counts.get(ip, 0) + 1
        self.url_counts[url] = self.url_counts.get(url, 0) + 1

        if status >= 400:
            self.ip_errors[ip] = self.ip_errors.get(ip, 0) + 1

        score = 0.0
        reasons = []

        if status >= 500:
            score += 0.30
            reasons.append("server_error_status")
        if status in (401, 403):
            score += 0.20
            reasons.append("auth_failure_status")
        if self.ip_counts[ip] > self.request_burst:
            score += 0.35
            reasons.append("ip_request_burst")
        if self.ip_errors.get(ip, 0) > self.error_burst:
            score += 0.20
            reasons.append("ip_error_burst")
        if method and method not in {"GET", "POST", "HEAD", "PUT", "DELETE", "PATCH", "OPTIONS"}:
            score += 0.20
            reasons.append("unusual_method")
        if len(url) > 150:
            score += 0.20
            reasons.append("long_url")
        if event.get("query"):
            qp = event.get("query").count("&") + 1
            if qp >= 8:
                score += 0.20
                reasons.append("excessive_query_params")
        if self.url_counts[url] > 500:
            score += 0.15
            reasons.append("single_url_hotspot")

        score = min(1.0, max(0.0, score))
        return {"score": round(score, 3), "reasons": reasons}
