# Demos on local development networks. See docs/LIVE_TESTS.md.
# GO_ZENON must name a checkout of go-zenon's dev branch.

.PHONY: demo-v1a demo-v1b

demo-v1a:
	scripts/demo.sh v1a

demo-v1b:
	scripts/demo.sh v1b
