from starlette.middleware.cors import CORSMiddleware

middleware = CORSMiddleware(
    app,
    allow_origins=("*",),
    allow_credentials=True,
)
