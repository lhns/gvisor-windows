# node:22-alpine: start-up and a 1e8-iteration loop
timeit node_start node -e 0
timeit node_loop node -e 'let s=0;for(let i=0;i<1e8;i++)s+=i;console.log(s)'
