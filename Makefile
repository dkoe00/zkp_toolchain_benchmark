N ?= 1 2 4 8 16 32 64 128
RUNS ?= 5

bench-gnark:
	cd gnark && go build -o ../bin/gnark-bench .
	GOMAXPROCS=4 python3 bench.py bin/gnark-bench $(RUNS) $(N)
