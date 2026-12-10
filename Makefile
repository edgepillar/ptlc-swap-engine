# Demos on local development networks. See docs/DEVNET_SWAP.md.
# GO_ZENON must name an upstream go-zenon checkout.

.PHONY: demo-v1a demo-v1b

demo-v1a:
	scripts/demo.sh v1a

demo-v1b:
	scripts/demo.sh v1b
