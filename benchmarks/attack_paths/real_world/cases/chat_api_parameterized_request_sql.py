# Extracted straight-line parameterized-query excerpt from a Flask chat API.
# Upstream: https://github.com/tusharsadhwani/chat_api
# Commit: e281a3ed32465fc5b78c75525254510badddbf63
# File: app.py, lines 80-89; Git blob: 7f81bef1044b028c596d126a15049dfb5171557b
# License: MIT; see LICENSES/CHAT-API-MIT.txt.
# This excerpt demonstrates request.args data bound separately from fixed SQL text.
# The fixture is parsed, never executed.

verificaton_code = request.args['token']
query = cursor.execute(
    """
    SELECT id
    FROM users
    WHERE verification_code = ?;
    """,
    (verificaton_code,)
)
