from setuptools import setup, find_packages

setup(
    name="aws-security-auditor",
    version="1.0.0",
    description="AWS security posture auditor with Cyber Kill Chain mapping",
    author="aws-security-auditor contributors",
    python_requires=">=3.9",
    packages=find_packages(),
    install_requires=[
        "boto3>=1.34.0",
        "botocore>=1.34.0",
        "click>=8.1.0",
        "rich>=13.7.0",
    ],
    entry_points={
        "console_scripts": [
            "aws-auditor=aws_auditor.cli:main",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Programming Language :: Python :: 3",
        "License :: OSI Approved :: MIT License",
    ],
)
