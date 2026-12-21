import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import container_sweep, reaper
from .api import boxes, health, instances
from .models import init_db

logging.basicConfig(level=logging.INFO)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    reaper_task = asyncio.create_task(reaper.run_forever())
    container_sweep_task = asyncio.create_task(container_sweep.run_forever())
    yield
    reaper_task.cancel()
    container_sweep_task.cancel()


app = FastAPI(title="ctf-orchestrator", lifespan=lifespan)
app.include_router(health.router)
app.include_router(instances.router)
app.include_router(boxes.router)
