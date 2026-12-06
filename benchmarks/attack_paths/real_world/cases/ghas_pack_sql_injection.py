# Extracted positive SQL-injection example from GHAS-Pack.
# Upstream: https://github.com/VeVarunSharma/ghas-pack
# Commit: 055af2b2a888357a60a4385cfb5213b866f79ba6
# File: examples/vulnerable/python/sql_injection.py, lines 47 and 51-52.
# License: MIT; see LICENSES/GHAS-PACK-MIT.txt.
# The excerpt retains the request source, f-string SQL construction, and sink.
# It is deliberately vulnerable training code, parsed but never executed.

name = request.args.get("name", "")
query = f"SELECT * FROM users WHERE name = '{name}'"
cursor.execute(query)
