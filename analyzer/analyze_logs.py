import argparse
import re
from pathlib import Path


ERROR_RULES = [
    {
        "stage": "AWS Authentication",
        "pattern": r"AssumeRoleWithWebIdentity|WebIdentityErr|InvalidClientTokenId|ExpiredToken|Unable to locate credentials|could not assume role",
        "cause": "GitHub Actions could not authenticate with AWS.",
        "solution": "Verify the GitHub OIDC provider, IAM role trust policy, role ARN and workflow permissions."
    },
    {
        "stage": "Terraform Init / S3 Backend",
        "pattern": r"NoSuchBucket|AccessDenied.*[Ss]3|Error loading state|Error configuring the backend|Failed to get existing workspaces|failed to download provider",
        "cause": "Terraform could not initialize the backend or download required providers.",
        "solution": "Check the S3 bucket name, AWS permissions, backend configuration and provider registry connectivity."
    },
    {
        "stage": "Terraform Setup",
        "pattern": r"terraform: command not found|terraform.*not recognized|Unsupported Terraform Core version|Terraform version.*not supported",
        "cause": "Terraform is missing or the configured Terraform version is incompatible.",
        "solution": "Check the Terraform installation step and required_version configuration."
    },
    {
        "stage": "Terraform Format",
        "pattern": r"terraform fmt.*failed|terraform fmt -check.*(failed|error)|main\.tf.*not formatted|formatting differences",
        "cause": "Terraform files do not follow the required formatting.",
        "solution": "Run terraform fmt -recursive and commit the formatting changes."
    },
    {
        "stage": "Checkov Security Scan",
        "pattern": r"checkov.*(failed|error)|Failed checks|Checkov.*FAILED|CKV_[A-Z0-9_-]+",
        "cause": "One or more Terraform security policies failed.",
        "solution": "Review the Checkov findings and correct the insecure Terraform configuration."
    },
    {
        "stage": "Terraform Validate",
        "pattern": r"Unsupported argument|Unsupported block type|Invalid reference|Missing required argument|Reference to undeclared|Invalid resource type|Invalid provider configuration",
        "cause": "Terraform configuration contains an invalid argument, reference, block or resource definition.",
        "solution": "Review the Terraform configuration and correct the reported resource argument or reference."
    },
    {
        "stage": "Terraform State Lock",
        "pattern": r"Error acquiring the state lock|state lock.*held|ConditionalCheckFailedException|Error locking state",
        "cause": "Terraform could not acquire the remote state lock.",
        "solution": "Check whether another Terraform operation is running. Do not force-unlock unless you have confirmed the lock is stale."
    },
    {
        "stage": "Terraform Apply",
        "pattern": r"Error: creating|Error: updating|Error: deleting|Error applying|Apply failed|terraform apply.*failed",
        "cause": "AWS rejected or failed an infrastructure resource operation.",
        "solution": "Inspect the AWS error message, IAM permissions, resource configuration and service quotas."
    },
    {
        "stage": "Terraform Plan",
        "pattern": r"Planning failed|Error:.*(planning|refreshing)|terraform plan.*failed",
        "cause": "Terraform could not generate an infrastructure execution plan.",
        "solution": "Check provider authentication, configuration, data sources and AWS permissions."
    }
]


def analyze_log(log_path):

    path = Path(log_path)

    if not path.is_file():
        print(f"ERROR: Log file not found: {log_path}")
        return

    try:
        log_content = path.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        print(f"ERROR: Could not read log file: {error}")
        return

    if not log_content.strip():
        print("ERROR: Log file is empty.")
        return

    print("\n========== TERRAFORM CI/CD FAILURE ANALYSIS ==========\n")

    detected = False

    for rule in ERROR_RULES:

        if re.search(rule["pattern"], log_content, re.IGNORECASE):

            detected = True

            error_lines = [
                line.strip()
                for line in log_content.splitlines()
                if re.search(
                    r"Error:|AccessDenied|Unsupported argument|FAILED",
                    line,
                    re.IGNORECASE
                )
            ]

            print(f"Failed Stage : {rule['stage']}")

            print("Detected Error:")
            if error_lines:
                for line in error_lines[:5]:
                    print(f"  {line}")
            else:
                print("  Matching failure pattern found in the log.")

            print(f"\nRoot Cause   : {rule['cause']}")
            print(f"\nSolution     : {rule['solution']}")
            print("\n------------------------------------------------------")

    if not detected:
        print("Root cause could not be identified using known patterns.")
        print("Further investigation or AI-based analysis is required.")

    print("\n========== ANALYSIS COMPLETED ==========\n")


def main():

    parser = argparse.ArgumentParser(
        description="Terraform CI/CD Failure Analyzer"
    )

    parser.add_argument(
        "log_file",
        help="Path to the GitHub Actions failure log"
    )

    args = parser.parse_args()

    analyze_log(args.log_file)


if __name__ == "__main__":
    main()