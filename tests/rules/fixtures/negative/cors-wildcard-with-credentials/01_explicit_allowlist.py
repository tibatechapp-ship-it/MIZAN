from starlette.middleware.cors import CORSMiddleware

CORSMiddleware(app, allow_origins=["https://trusted.example"], allow_credentials=True)
