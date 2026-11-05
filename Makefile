.PHONY: all start dev stop setup test

all: dev

start:
	@./start.sh

dev:
	@./start.sh

stop:
	@./stop.sh

setup:
	@./setup.sh

test:
	@./test.sh
