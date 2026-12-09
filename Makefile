N ?= 1 2 4 8 16 32 64 128
RUNS ?= 5

bench: bench-gnark bench-noir

bench-gnark:
	cd gnark && go build -o ../bin/gnark-bench .
	python3 bench.py bin/gnark-bench $(RUNS) $(N)

bench-noir:
	cd noir && nargo fetch --workspace
	python3 bench.py noir/noir-bench $(RUNS) $(N)
