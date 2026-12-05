# Historical, confirmed SQL-injection path from Blue Yonder postgraas_server.
# CVE: CVE-2018-25088 (CWE-89); patched by upstream commit
# 7cd8d016edc74a78af0d81c948bfafbcc93c937c (release 2.0.0).
# Vulnerable snapshot: tag v2.0.0b2, resolved commit
# 6789dbbd1ad71398176885dc7edf9667f236602f.
# Primary sink file: postgraas_server/backends/postgres_cluster/postgres_cluster_driver.py
# lines 19-24; Git blob b6a1d6b83c99d2a0f92aeff9cede38ad20830300.
# Related source/call-chain files:
#   postgraas_server/management_resources.py:126-168
#   blob e949bb4928b4bed848c278ff6c355708fef5c3c6
#   postgraas_server/backends/postgres_cluster/__init__.py:9-12
#   blob 253dc7d3d93af73268c46292a155e2a19b27b512
# License: Apache-2.0; see LICENSES/POSTGRAAS-APACHE-2.0.txt.
#
# IMPORTANT: The real source is Flask-RESTful reqparse.RequestParser.parse_args().
# MIZAN's currently modelled request sources do not include this wrapper, so this
# confirmed CVE is marked out_of_scope and is NOT scored or claimed as detected.
# This fixture is parsed only; it is never executed.

class DBInstanceCollectionResource(Resource):
    def post(self):
        parser = reqparse.RequestParser()
        parser.add_argument('db_name', required=True, type=str, help='name of the db')
        parser.add_argument('db_username', required=True, type=str, help='username of the db')
        parser.add_argument('db_pwd', required=True, type=str, help='pass of the db user')
        args = parser.parse_args()

        db_credentials = {
            "db_name": args['db_name'],
            "db_username": args['db_username'],
            "db_pwd": args['db_pwd'],
            "host": current_app.postgraas_backend.hostname,
            "port": current_app.postgraas_backend.port
        }
        db_entry.container_id = current_app.postgraas_backend.create(db_entry, db_credentials)


class PGClusterBackend(object):
    def create(self, entity, connection_info):
        pgcd.create_postgres_db(connection_info, self.config)


def check_db_or_user_exists(db_name, db_user, config):
    con = _create_pg_connection(config)
    cur = con.cursor()
    cur.execute("SELECT 1 FROM pg_database WHERE datname='{}';".format(db_name))
    db_exists = cur.fetchone() is not None
    cur.execute("SELECT 1 FROM pg_roles WHERE rolname='{}';".format(db_user))
    user = cur.fetchone()
    user_exists = user is not None
    return db_exists or user_exists


def create_postgres_db(connection_dict, config):
    if check_db_or_user_exists(connection_dict["db_name"], connection_dict["db_username"], config):
        raise ValueError("db or user already exists")
