N ?= 1 2 4 8 16 32 64 128
RUNS ?= 5

bench: bench-gnark bench-noir bench-halo2

bench-gnark:
	cd gnark && go build -o ../bin/gnark-bench .
	python3 bench.py bin/gnark-bench $(RUNS) $(N)

bench-noir:
	cd noir && nargo fetch --workspace
	python3 bench.py noir/noir-bench $(RUNS) $(N)

# halo2's universal setup is generated once (about a minute) into halo2/params.
bench-halo2:
	cd halo2 && cargo build --release
	test -d halo2/params || halo2/target/release/halo2-bench srs
	python3 bench.py halo2/target/release/halo2-bench $(RUNS) $(N)
