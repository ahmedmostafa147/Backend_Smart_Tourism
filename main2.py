from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from auth import router as auth_router
from search import router as search_router
import uvicorn
app = FastAPI()

app.add_middleware(SessionMiddleware, secret_key="REDACTED")

app.include_router(auth_router, prefix="/auth", tags=["auth"])
app.include_router(search_router, prefix="/search", tags=["search"])


if __name__ == "__main__":

     uvicorn.run(app, host="localhost", port=8000)
     