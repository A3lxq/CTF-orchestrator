import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import config, container_sweep, health_check, reaper
from .api import boxes, health, instances
from .models import init_db

logging.basicConfig(level=logging.INFO)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    # Once synchronously before serving traffic -- the exact "after a
    # reboot" case P1.7 exists for: every RUNNING row from before a
    # restart is still trusted as live until this runs once.
    await health_check.check_once()
    reaper_task = asyncio.create_task(reaper.run_forever())
    container_sweep_task = asyncio.create_task(container_sweep.run_forever())
    health_check_task = asyncio.create_task(health_check.run_forever())
    yield
    reaper_task.cancel()
    container_sweep_task.cancel()
    health_check_task.cancel()


_is_production = config.APP_ENV == "production"
app = FastAPI(
    title="ctf-orchestrator",
    lifespan=lifespan,
    docs_url=None if _is_production else "/docs",
    redoc_url=None if _is_production else "/redoc",
    openapi_url=None if _is_production else "/openapi.json",
)
app.include_router(health.router)
app.include_router(instances.router)
app.include_router(boxes.router)
