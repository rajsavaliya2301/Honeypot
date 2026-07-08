"""Setup script for the Honeypot package."""

from __future__ import annotations

from setuptools import find_packages, setup

setup(
    name="honeypot-threat-monitor",
    version="1.1.0",
    description="Honeypot — Low-Interaction Honeypot & Threat Monitor for Windows",
    author="Honeypot Project",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "paramiko>=3.0.0",
        "flask>=3.0.0",
        "pyyaml>=6.0",
        "click>=8.1.0",
        "python-json-logger>=2.0.0",
    ],
    extras_require={
        "dashboard": ["streamlit>=1.28.0", "plotly>=5.18.0", "pandas>=2.0.0"],
        "simulator": ["requests>=2.31.0"],
        "all": [
            "streamlit>=1.28.0", "plotly>=5.18.0", "pandas>=2.0.0",
            "requests>=2.31.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "honeypot=honeypot.cli:main",
        ],
    },
    python_requires=">=3.10",
    classifiers=[
        "Development Status :: 4 - Beta",
        "Environment :: Win32 (MS Windows)",
        "Intended Audience :: Developers",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Operating System :: Microsoft :: Windows",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: System :: Networking :: Monitoring",
    ],
)
