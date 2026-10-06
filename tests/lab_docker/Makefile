# tests/lab_docker/Makefile — ISOLATED docker attack lab for the nids
# V1.9 detector. Run from anywhere: make -C tests/lab_docker <target>
#
# Isolation: labnet is created --internal (no host-LAN/internet route)
# with a pinned 172.30.0.0/24 subnet; every container attaches ONLY to
# labnet. run_attacks.sh re-verifies all of this and aborts otherwise.

LAB_DIR := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
REPO_ROOT := $(abspath $(LAB_DIR)/../..)
COMPOSE := docker compose --project-directory $(LAB_DIR) -f $(LAB_DIR)/docker-compose.yml

.DEFAULT_GOAL := help
.PHONY: help net-up net-down up down build attacks dry-run validate isolation-check all

help:
	@echo "targets: net-up up down teardown attacks dry-run validate isolation-check all"

net-up:
	@if docker network inspect labnet >/dev/null 2>&1; then \
		echo "labnet already exists"; \
	else \
		echo "creating internal labnet 172.30.0.0/24 (no external route)"; \
		docker network create --internal --subnet 172.30.0.0/24 labnet; \
	fi

net-down:
	docker network rm labnet || true

up: net-up
	$(COMPOSE) up -d --build

build: net-up
	$(COMPOSE) build

down:
	$(COMPOSE) down -v

teardown:
	$(COMPOSE) down -v && docker network rm labnet

dry-run:
	bash $(LAB_DIR)/run_attacks.sh --dry-run

attacks:
	bash $(LAB_DIR)/run_attacks.sh

validate:
	bash $(LAB_DIR)/validate_gate.sh

isolation-check:
	@docker network inspect labnet \
		--format 'labnet: internal={{.Internal}} driver={{.Driver}} subnet={{range .IPAM.Config}}{{.Subnet}} {{end}}'; \
	for c in victim-web victim-ssh attacker; do \
		nets=$$(docker inspect -f '{{range $$k,$$v := .NetworkSettings.Networks}}{{$$k}} {{end}}' $$c | wc -w); \
		ip=$$(docker inspect -f '{{.NetworkSettings.Networks.labnet.IPAddress}}' $$c); \
		echo "$$c: labnet=$$ip (network count: $$nets)"; \
		if [ "$$nets" -ne 1 ]; then echo "  ERROR: $$c attached to >1 network"; exit 1; fi; \
		case "$$ip" in 172.30.0.*) ;; *) echo "  ERROR: $$c outside 172.30.0.0/24"; exit 1;; esac; \
	done; \
	docker network inspect labnet --format '{{.Internal}}' | grep -qx true \
		|| { echo "  ERROR: labnet is not internal"; exit 1; }; \
	echo "isolation-check OK"

all: up attacks validate
