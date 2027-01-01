#!/usr/bin/env python2

from setuptools import setup, find_packages
import os


def read(fname):
    return open(os.path.join(os.path.dirname(__file__), fname)).read()


setup(
    name='opsview',
    version='0.9.1',
    description='Opsview REST API client',
    license='GPLv3',
    long_description=read('README.md'),
    author='Philipp Schmitt',
    author_email='philipp@schmitt.co',
    url='https://github.com/pschmitt/python-opsview',
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        'futures; python_version == "2.7"',
        'requests'
    ],
    keywords=['opsview', 'monitoring', 'rest', 'client'],
    classifiers=[
        'License :: OSI Approved :: GNU General Public License v3 (GPLv3)'
    ]
)
