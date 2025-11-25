.PHONY: dev-build dev-shell typecheck test all clean

dev-build:
	docker compose -f docker-compose.dev.yml build

dev-shell:
	docker compose -f docker-compose.dev.yml run --rm deployer-dev

typecheck:
	docker compose -f docker-compose.dev.yml run --rm deployer-dev mypy deployer/ remote/

test: typecheck
	docker compose -f docker-compose.dev.yml run --rm deployer-dev pytest -v

all: typecheck test

clean:
	docker compose -f docker-compose.dev.yml down
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
