# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
.PHONY: install test fixtures demo build-web check synth diff deploy destroy release

# Settings passed to every cdk command, for example:
#   make deploy CDK_ARGS="-c bucket=my-trail-bucket -c externalId=$$AKM_EXTERNAL_ID -c regions=us-east-1"
# See README.md, step 5. cdk.json only holds placeholders, so deploy and destroy need these settings.
# The cdk lines start with @ so make does not print CDK_ARGS (which can contain the externalId).
CDK_ARGS ?=

install:
	cd infra && npm install
	cd web && npm install
	python3 -m pip install -r requirements-dev.txt

test:
	python3 -m pytest -q tests

fixtures:
	python3 demo/generate_fixtures.py

demo:
	cd web && npm run demo

build-web:
	cd web && npm run build

check:
	cd infra && npm run check
	cd web && npm run check

synth:
	@cd infra && npx cdk synth $(CDK_ARGS)

diff:
	@cd infra && npx cdk diff --all $(CDK_ARGS)

deploy: build-web
	@cd infra && npx cdk deploy --all --require-approval broadening $(CDK_ARGS)

destroy:
	@cd infra && npx cdk destroy --all $(CDK_ARGS)

# Customer release archive from the committed tree (not the working tree): see tools/make_release.py.
release:
	rm -rf release/src && mkdir -p release/src
	git archive --format=tar HEAD | tar -x -C release/src
	python3 tools/make_release.py --source release/src --out release --commit "$$(git rev-parse --short HEAD)"
