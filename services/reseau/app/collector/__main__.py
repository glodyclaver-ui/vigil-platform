import asyncio
import logging
import os

from redis.asyncio import Redis

from ..config import get_settings
from ..db import make_engine, make_sessionmaker
from .notify import Notifier
from .worker import Collector

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")


def main() -> None:
    s = get_settings()
    own = frozenset(a.strip() for a in os.environ.get("OWN_ADDRESSES", "").split(",") if a.strip())
    collector = Collector(s, make_sessionmaker(make_engine(s.database_url)),
                          Redis.from_url(s.redis_url, decode_responses=True), Notifier(s), own)
    asyncio.run(collector.run())


if __name__ == "__main__":
    main()
