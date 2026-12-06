# Safe parameterized-query excerpt from the patched Parsl visualization endpoint.
# Upstream: https://github.com/Parsl/parsl
# Fixed commit: 013a928461e70f38a33258bd525a351ed828e974
# File: parsl/monitoring/visualization/views.py, lines 135-149.
# Git blob: 02e7b04a1b2d096d0c2087015b7c999f682e4e66
# License: Apache-2.0; see LICENSES/PARSL-APACHE-2.0.txt.
# Related fix: CVE-2026-21892; vulnerable parent snapshot commit
# 2c37ae3e75137095302dac5f9cd3ca956cb51a47.
# The fixed code uses SQLAlchemy text() with a named bind parameter and
# supplies workflow_id separately through params. Parsed only, never executed.

@app.route('/workflow/<workflow_id>/dag_<path>')
def workflow_dag_details(workflow_id, path):
    query = """SELECT task.task_id, task.task_func_name, task.task_depends, status.task_status_name
               FROM task LEFT JOIN status
               ON task.task_id = status.task_id
               AND task.run_id = status.run_id
               AND status.timestamp = (SELECT MAX(status.timestamp)
                                       FROM status
                                       WHERE status.task_id = task.task_id and status.run_id = task.run_id
                                      )
               WHERE task.run_id=:run_id"""

    df_tasks = pd.read_sql_query(sqlalchemy.text(query), db.engine, params={"run_id": workflow_id})
