from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.config import ORIGIN
from app.limiter import limiter
from app.routes.account import router as account_router
from app.routes.login import router as login_router
from app.routes.passkeys import router as passkeys_router
from app.routes.recovery import router as recovery_router
from app.routes.register import router as register_router

STATE_CHANGING_METHODS = {"POST", "PATCH", "DELETE"}

app = FastAPI()

# Rate limiting
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Reject cross-origin state-changing requests
@app.middleware("http")
async def check_origin(request: Request, call_next):
    if request.method in STATE_CHANGING_METHODS:
        origin = request.headers.get("origin")
        if origin is not None and origin != ORIGIN:
            return JSONResponse({"detail": "Forbidden"}, status_code=403)
    return await call_next(request)

# Routes
app.mount("/static", StaticFiles(directory="static"), name="static")

for router in (
    register_router,
    account_router,
    login_router,
    passkeys_router,
    recovery_router,
):
    app.include_router(router)

@app.get("/")
def home():
    return RedirectResponse("/static/index.html")