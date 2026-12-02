#!/bin/bash
# Runs on the HOST (nono credential_capture), never inside the sandbox.
# usage: eks-token.sh <aws-profile> <region> <cluster-name>  -> prints EKS bearer token
exec aws --profile "$1" --region "$2" eks get-token --cluster-name "$3" --query status.token --output text
