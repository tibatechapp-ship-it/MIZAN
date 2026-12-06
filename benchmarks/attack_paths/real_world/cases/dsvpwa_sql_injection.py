# Extracted excerpt from DSVPWA, dsvpwa/attacks.py lines 100-104.
# Upstream: https://github.com/sgabe/DSVPWA
# Commit: 2e2abd644c39ad0d82a6a02f0e9d944f7bc123a0
# License: MIT; see LICENSES/DSVPWA-MIT.txt.
# Adaptation: imports and unrelated response rendering omitted; request access
# remains represented by handler.params. This excerpt is parsed, never run.

params = handler.params
cursor = handler.server.connection.cursor()
user_id = "9999999" if "id" not in params else params["id"][0]
cursor.execute("SELECT id, username FROM users WHERE id=" + user_id)
