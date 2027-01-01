# Everything runs in Docker, so that's the only requirement besides make.
P4C_IMG := p4lang/p4c@sha256:1254e338bd24df27ff4986b2f6a266ae78abb9179dd7accb59df9a8b6f18e298
P4C := docker run --rm -v "$(CURDIR):/workdir" -w /workdir $(P4C_IMG) p4c-bm2-ss --arch v1model
TEST := docker compose -f docker-compose.yml -f docker-compose.test.yml

.PHONY: help p4-build start stop restart controller mn-cli mn-log test test-network docs clean

help:
	@echo "make start         build everything, start the network and the controller"
	@echo "make mn-cli        open the Mininet CLI (Ctrl-D detaches, the network keeps running)"
	@echo "make controller    follow the controller's log"
	@echo "make stop          stop everything"
	@echo "make test          unit tests (needs pip install -r requirements.txt pytest)"
	@echo "make test-network  end-to-end checks with real traffic"

# --- P4 programs ---

p4-build: p4src/build/nat.json p4src/build/pat.json

p4src/build/%.json: p4src/%.p4
	@mkdir -p p4src/build
	$(P4C) -o $@ --p4runtime-files p4src/build/$*-p4info.txt $<

# --- Running ---

start: p4-build
	docker compose up -d --build

stop:
	docker compose down -t 2

restart: stop start

controller:
	docker compose logs -f controller

mn-cli:
	-@docker attach --detach-keys "ctrl-d" mininet || echo "*** Detached from the Mininet CLI"

mn-log:
	docker compose logs -f mininet

# --- Tests ---

test:
	python3 -m pytest -q

test-network: p4-build
	$(TEST) up --build -t 2 --exit-code-from mininet --abort-on-container-exit; \
	status=$$?; $(TEST) down -t 2; exit $$status

# --- Other ---

# API reference for the switch client library, in docs/ (needs pip install pdoc)
docs:
	PYTHONPATH=.:util/lib pdoc --output-dir docs util.lib.p4_cli.switch util.lib.p4_cli.helper

clean:
	rm -rf p4src/build docs
