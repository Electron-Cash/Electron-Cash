#!/bin/sh
set -e
protoc --python_out=. --proto_path=./protobuf fusion.proto
protoc --python_out=. --proto_path=./protobuf fusion_token.proto
