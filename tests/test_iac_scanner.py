import tempfile
import unittest
from pathlib import Path

from mizan.iac_scanner import scan_iac_repository


class IaCScannerTests(unittest.TestCase):
    def _scan(self, files):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, content in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content, encoding="utf-8")
            return scan_iac_repository(root)

    def test_iam_policy_with_wildcard_action_and_resource_is_flagged(self):
        result = self._scan({
            "infra/template.yaml": (
                "Resources:\n"
                "  AdminPolicy:\n"
                "    Type: AWS::IAM::Policy\n"
                "    Properties:\n"
                "      PolicyDocument:\n"
                "        Version: '2012-10-17'\n"
                "        Statement:\n"
                "          - Effect: Allow\n"
                "            Action: '*'\n"
                "            Resource: '*'\n"
                "      Users: [!Ref UserName]\n"
            )
        })
        self.assertIn(
            "iac-iam-full-wildcard-policy",
            {item["rule"] for item in result["findings"]},
        )

    def test_role_inline_policy_wildcard_is_flagged(self):
        result = self._scan({
            "cloudformation/role.yaml": (
                "Resources:\n"
                "  Role:\n"
                "    Type: AWS::IAM::Role\n"
                "    Properties:\n"
                "      Policies:\n"
                "        - PolicyName: Admin\n"
                "          PolicyDocument:\n"
                "            Statement:\n"
                "              - Effect: Allow\n"
                "                Action: ['*']\n"
                "                Resource: ['*']\n"
            )
        })
        self.assertIn(
            "iac-iam-full-wildcard-policy",
            {item["rule"] for item in result["findings"]},
        )

    def test_s3_public_access_block_disabled_is_flagged(self):
        result = self._scan({
            "aws/bucket.yaml": (
                "Resources:\n"
                "  Bucket:\n"
                "    Type: AWS::S3::Bucket\n"
                "    Properties:\n"
                "      PublicAccessBlockConfiguration:\n"
                "        BlockPublicAcls: false\n"
                "        BlockPublicPolicy: true\n"
                "        IgnorePublicAcls: true\n"
                "        RestrictPublicBuckets: true\n"
            )
        })
        self.assertIn(
            "iac-s3-public-access-unblocked",
            {item["rule"] for item in result["findings"]},
        )

    def test_public_ssh_security_group_is_flagged(self):
        result = self._scan({
            "iac/network.yaml": (
                "Resources:\n"
                "  SSH:\n"
                "    Type: AWS::EC2::SecurityGroup\n"
                "    Properties:\n"
                "      SecurityGroupIngress:\n"
                "        - IpProtocol: tcp\n"
                "          FromPort: 22\n"
                "          ToPort: 22\n"
                "          CidrIp: 0.0.0.0/0\n"
            )
        })
        self.assertIn(
            "iac-open-admin-ingress",
            {item["rule"] for item in result["findings"]},
        )

    def test_public_s3_bucket_policy_is_flagged(self):
        result = self._scan({
            "cloudformation/bucket-policy.yaml": (
                "Resources:\n"
                "  PublicPolicy:\n"
                "    Type: AWS::S3::BucketPolicy\n"
                "    Properties:\n"
                "      PolicyDocument:\n"
                "        Statement:\n"
                "          - Effect: Allow\n"
                "            Principal: '*'\n"
                "            Action: s3:GetObject\n"
                "            Resource: 'arn:aws:s3:::public-bucket/*'\n"
            )
        })
        self.assertIn(
            "iac-s3-public-bucket-policy",
            {item["rule"] for item in result["findings"]},
        )

    def test_iam_user_inline_wildcard_policy_is_flagged(self):
        result = self._scan({
            "aws/user.yaml": (
                "Resources:\n"
                "  User:\n"
                "    Type: AWS::IAM::User\n"
                "    Properties:\n"
                "      Policies:\n"
                "        - PolicyName: Admin\n"
                "          PolicyDocument:\n"
                "            Statement:\n"
                "              - Effect: Allow\n"
                "                Action: '*'\n"
                "                Resource: '*'\n"
            )
        })
        self.assertIn(
            "iac-iam-full-wildcard-policy",
            {item["rule"] for item in result["findings"]},
        )

    def test_public_rds_instance_is_flagged(self):
        result = self._scan({
            "cloudformation/database.yaml": (
                "Resources:\n"
                "  Database:\n"
                "    Type: AWS::RDS::DBInstance\n"
                "    Properties:\n"
                "      PubliclyAccessible: true\n"
            )
        })
        self.assertIn(
            "iac-public-rds-instance",
            {item["rule"] for item in result["findings"]},
        )

    def test_safe_cloudformation_template_has_no_findings(self):
        result = self._scan({
            "infra/template.yaml": (
                "Resources:\n"
                "  Policy:\n"
                "    Type: AWS::IAM::Policy\n"
                "    Properties:\n"
                "      PolicyDocument:\n"
                "        Statement:\n"
                "          - Effect: Allow\n"
                "            Action: ['s3:GetObject']\n"
                "            Resource: 'arn:aws:s3:::private-bucket/*'\n"
                "      Users: [!Ref UserName]\n"
            )
        })
        self.assertEqual(result["findings"], [])
        self.assertNotIn("error", result)

    def test_invalid_template_marks_iac_scan_incomplete(self):
        result = self._scan({"infra/template.yaml": "Resources: [invalid"})
        self.assertIn(
            "iac-template-parse-error",
            {item["rule"] for item in result["findings"]},
        )
        self.assertIn("error", result)


if __name__ == "__main__":
    unittest.main()
