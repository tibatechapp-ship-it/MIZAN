import base64
import unittest
from unittest.mock import patch

from scripts import verify_all_tags


class TagVerificationCredentialTests(unittest.TestCase):
    @patch("scripts.verify_all_tags.subprocess.run")
    def test_https_token_is_passed_as_ephemeral_git_config(self, run):
        run.return_value.returncode = 0
        run.return_value.stdout = "abc123 refs/tags/v1.0.0\n"
        run.return_value.stderr = ""
        token = "ghp_example_sensitive_token"
        refs = verify_all_tags.remote_tags(
            "https://github.com/example/project.git", token=token
        )
        self.assertEqual(refs, {"v1.0.0": "abc123"})
        command = run.call_args.args[0]
        environment = run.call_args.kwargs["env"]
        self.assertNotIn(token, " ".join(command))
        self.assertEqual(environment["GIT_CONFIG_KEY_0"], "http.extraheader")
        self.assertNotIn(token, environment["GIT_CONFIG_VALUE_0"])
        decoded = base64.b64decode(
            environment["GIT_CONFIG_VALUE_0"].split()[-1]
        ).decode("utf-8")
        self.assertEqual(decoded, f"x-access-token:{token}")

    @patch.dict("os.environ", {"MIZAN_GH_TOKEN": "ghp_example_sensitive_token"})
    @patch("scripts.verify_all_tags.local_tags", return_value={})
    @patch("scripts.verify_all_tags.remote_tags", return_value={})
    @patch("scripts.verify_all_tags.sh")
    def test_main_never_rewrites_remote_url(self, sh, remote_tags, local_tags):
        sh.side_effect = [
            "https://github.com/example/project.git",
            "deadbeef",
        ]
        with patch("scripts.verify_all_tags.sys.argv", ["verify_all_tags.py"]):
            self.assertEqual(verify_all_tags.main(), 0)
        remote_tags.assert_called_once_with(
            "https://github.com/example/project.git",
            token="ghp_example_sensitive_token",
        )
        self.assertEqual(sh.call_count, 2)
        self.assertEqual(
            sh.call_args_list[0].args[0],
            ["git", "remote", "get-url", "origin"],
        )
        self.assertEqual(
            sh.call_args_list[1].args[0],
            ["git", "rev-parse", "HEAD"],
        )


if __name__ == "__main__":
    unittest.main()
