from flask_cors import CORS

CORS(app, origins=["https://trusted.example", "*"], supports_credentials=True)
