from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from functions.auth import router as auth_router
from functions.search import router as search_router
app = FastAPI()

app.add_middleware(SessionMiddleware, secret_key="REDACTED")

app.include_router(auth_router, prefix="functions/auth.py", tags=["auth"])
app.include_router(search_router, prefix="functions/search", tags=["search"])

     