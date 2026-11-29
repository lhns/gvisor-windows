# CPU loop (same on every column, results 2y): a fixed pure-CPU Python loop, about 6 s on a fast Linux host.
timeit cpu_loop timeout -s KILL 300 python -c 'import sys
s = 0
for i in range(80000000): s += i * i % 7
print(s)'
