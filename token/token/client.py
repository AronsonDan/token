import aioboto3


def get_async(aws_access_key_id, aws_secret_access_key, region_name='us-east-1'):
    """Get an async aioboto3 IAM client context manager."""
    session = aioboto3.Session()
    return session.client(
        'iam',
        aws_access_key_id=aws_access_key_id,
        aws_secret_access_key=aws_secret_access_key,
        region_name=region_name
    )
