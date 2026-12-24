.PHONY: lint typecheck test test-adversarial build check

lint:
	npm run lint

typecheck:
	npm run typecheck

test:
	npm test

build:
	npm run build

test-adversarial: build
	npm run test:adversarial

check: lint typecheck test build test-adversarial
