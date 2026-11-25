"""Bù sai số đồng hồ giữa client và server.

Server chỉ chấp nhận |now - timestamp| <= W. Nếu đồng hồ client lệch quá W thì mọi
request đều bị từ chối. Client ước lượng độ lệch từ header `Date` của bất kỳ phản hồi
nào (kể cả 401) rồi cộng vào timestamp. `Date` có độ phân giải 1 giây, đủ cho W = 60s.
"""
import time
from email.utils import parsedate_to_datetime
from typing import Callable, Optional


def offset_from_date_header(date_header: Optional[str], local_time: float) -> Optional[float]:
    """Trả về (giờ server - giờ client) theo giây, hoặc None nếu header thiếu/sai."""
    if not date_header:
        return None
    try:
        server_time = parsedate_to_datetime(date_header).timestamp()
    except (TypeError, ValueError):
        return None
    return server_time - local_time


class SyncedClock:
    """Đồng hồ có thể gọi như hàm (giống time.time), đã cộng độ lệch với server."""

    def __init__(self, base: Callable[[], float] = time.time):
        self._base = base
        self.offset = 0.0

    def __call__(self) -> float:
        return self._base() + self.offset

    def sync_from_response(self, response, max_offset: float = 24 * 3600) -> bool:
        """Cập nhật độ lệch từ phản hồi HTTP. Từ chối giá trị vô lý (quá `max_offset`)."""
        off = offset_from_date_header(response.headers.get("Date"), self._base())
        if off is None or abs(off) > max_offset:
            return False
        self.offset = off
        return True
