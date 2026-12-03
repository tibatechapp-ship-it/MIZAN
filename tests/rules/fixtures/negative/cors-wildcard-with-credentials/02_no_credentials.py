from starlette.middleware.cors import CORSMiddleware

CORSMiddleware(app, allow_origins=["*"], allow_credentials=False)
