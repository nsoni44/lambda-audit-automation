"""
AWS Client wrapper for Lambda Security Audit
Handles all AWS API interactions
"""
import boto3
from botocore.exceptions import ClientError
from typing import List, Dict, Any, Optional
import logging

logger = logging.getLogger(__name__)


class AWSClientError(Exception):
    """AWS client error"""
    pass


class AWSClient:
    """Wrapper around boto3 clients for Lambda audit operations"""
    
    def __init__(self, region: Optional[str] = None, profile: Optional[str] = None,
                 role_arn: Optional[str] = None, external_id: Optional[str] = None,
                 access_key: Optional[str] = None, secret_key: Optional[str] = None):
        """
        Initialize AWS clients using the standard AWS credential chain

        Args:
            region: AWS region (falls back to the profile or environment)
            profile: Named AWS profile, including SSO profiles
            role_arn: Role to assume with STS before auditing
            external_id: External ID required by the role, if any
            access_key: Deprecated static access key from a config file
            secret_key: Deprecated static secret key from a config file
        """
        try:
            session = boto3.Session(
                profile_name=profile,
                region_name=region,
                aws_access_key_id=access_key,
                aws_secret_access_key=secret_key,
            )
            region = region or session.region_name
            if not region:
                raise AWSClientError(
                    "No AWS region set. Use --region, AWS_REGION or a profile with a region."
                )
            if role_arn:
                session = self._assume_role(session, role_arn, external_id, region)

            self.lambda_client = session.client('lambda', region_name=region)
            self.iam_client = session.client('iam', region_name=region)
            self.region = region
        except AWSClientError:
            raise
        except Exception as e:
            raise AWSClientError(f"Failed to initialize AWS client: {e}")

    @staticmethod
    def _assume_role(session, role_arn: str, external_id: Optional[str], region: str):
        """Return a session that uses short-lived credentials for role_arn"""
        params = {'RoleArn': role_arn, 'RoleSessionName': 'lambda-security-audit'}
        if external_id:
            params['ExternalId'] = external_id
        creds = session.client('sts', region_name=region).assume_role(**params)['Credentials']
        return boto3.Session(
            aws_access_key_id=creds['AccessKeyId'],
            aws_secret_access_key=creds['SecretAccessKey'],
            aws_session_token=creds['SessionToken'],
            region_name=region,
        )

    def list_lambda_functions(self) -> List[Dict[str, Any]]:
        """
        List all Lambda functions in the region
        
        Returns:
            List of Lambda function metadata
        """
        try:
            functions = []
            paginator = self.lambda_client.get_paginator('list_functions')
            
            for page in paginator.paginate():
                functions.extend(page.get('Functions', []))
            
            logger.info(f"Found {len(functions)} Lambda functions")
            return functions
        except ClientError as e:
            raise AWSClientError(f"Failed to list Lambda functions: {e}")
    
    def get_lambda_function(self, function_name: str) -> Dict[str, Any]:
        """
        Get Lambda function details
        
        Args:
            function_name: Name of the Lambda function
            
        Returns:
            Function metadata and configuration
        """
        try:
            response = self.lambda_client.get_function(
                FunctionName=function_name
            )
            return response
        except ClientError as e:
            raise AWSClientError(
                f"Failed to get Lambda function {function_name}: {e}"
            )
    
    def get_lambda_function_code(self, function_name: str) -> bytes:
        """
        Download Lambda function code
        
        Args:
            function_name: Name of the Lambda function
            
        Returns:
            ZIP file bytes
        """
        try:
            response = self.lambda_client.get_function(
                FunctionName=function_name
            )
            
            code_location = response['Code']['Location']
            
            # Download from S3
            import requests
            response = requests.get(code_location, timeout=60)
            response.raise_for_status()
            
            return response.content
        except Exception as e:
            raise AWSClientError(
                f"Failed to download Lambda code for {function_name}: {e}"
            )
    
    def get_lambda_policy(self, function_name: str) -> Optional[Dict[str, Any]]:
        """
        Get Lambda function policy
        
        Args:
            function_name: Name of the Lambda function
            
        Returns:
            Policy document or None if not found
        """
        try:
            response = self.lambda_client.get_policy(
                FunctionName=function_name
            )
            
            import json
            policy = json.loads(response.get('Policy', '{}'))
            return policy
        except ClientError as e:
            if e.response['Error']['Code'] == 'ResourceNotFoundException':
                return None
            raise AWSClientError(
                f"Failed to get Lambda policy for {function_name}: {e}"
            )
    
    def get_iam_role(self, role_name: str) -> Dict[str, Any]:
        """
        Get IAM role details
        
        Args:
            role_name: Name of the IAM role
            
        Returns:
            Role metadata
        """
        try:
            response = self.iam_client.get_role(RoleName=role_name)
            return response['Role']
        except ClientError as e:
            raise AWSClientError(f"Failed to get IAM role {role_name}: {e}")
    
    def get_role_policies(self, role_name: str) -> Dict[str, Any]:
        """
        Get all inline and attached policies for a role
        
        Args:
            role_name: Name of the IAM role
            
        Returns:
            Dictionary with inline and attached policies
        """
        try:
            # Inline policies
            inline_policies = {}
            paginator = self.iam_client.get_paginator('list_role_policies')
            
            for page in paginator.paginate(RoleName=role_name):
                for policy_name in page.get('PolicyNames', []):
                    response = self.iam_client.get_role_policy(
                        RoleName=role_name,
                        PolicyName=policy_name
                    )
                    inline_policies[policy_name] = response['RolePolicyDocument']
            
            # Attached policies
            attached_policies = {}
            attach_paginator = self.iam_client.get_paginator(
                'list_attached_role_policies'
            )
            
            for page in attach_paginator.paginate(RoleName=role_name):
                for policy in page.get('AttachedPolicies', []):
                    attached_policies[policy['PolicyName']] = policy
            
            return {
                'inline': inline_policies,
                'attached': attached_policies
            }
        except ClientError as e:
            raise AWSClientError(
                f"Failed to get policies for role {role_name}: {e}"
            )
    
    def check_public_access(self, function_name: str) -> bool:
        """
        Check if Lambda function has public access
        
        Args:
            function_name: Name of the Lambda function
            
        Returns:
            True if publicly accessible
        """
        try:
            policy = self.get_lambda_policy(function_name)
            
            if not policy or 'Statement' not in policy:
                return False
            
            for statement in policy['Statement']:
                if statement.get('Effect') == 'Allow':
                    principal = statement.get('Principal', {})
                    
                    # Check for wildcard principal
                    if principal == '*':
                        return True

                    if isinstance(principal, dict):
                        for key in ('AWS', 'Service'):
                            value = principal.get(key)
                            values = value if isinstance(value, list) else [value]
                            if '*' in values:
                                return True

            return False
        except Exception as e:
            logger.error(f"Error checking public access: {e}")
            return False
