import httpx
from fastapi import FastAPI, Request, Response
from fastapi.staticfiles import StaticFiles

REAL = "https://localhost:8000"

app = FastAPI()
client = httpx.AsyncClient(verify=False)  # local demo only: skips cert check

@app.api_route("/{path:path}", methods=["GET", "POST", "PATCH", "DELETE"])
async def relay(path: str, request: Request):
    url = f"{REAL}/{path}"
    headers = {"Content-Type": request.headers.get("content-type", "application/json")}
    # the relay passes the victim's request on, as a phishing kit would
    r = await client.request(request.method, url, content=await request.body(),
                             headers=headers)
    out = Response(content=r.content, status_code=r.status_code,
                   media_type=r.headers.get("content-type"))
    return out