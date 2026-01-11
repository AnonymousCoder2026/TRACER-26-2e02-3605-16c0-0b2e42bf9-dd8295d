This folder contains the CPU multi-threaded implementation of TRACER.

The "memory_test" folder contains the two different tree implementations used and discussed in the paper, for comparing TRACER automaton storage performance with the classic approach of storing a trie tree, and the much more efficient one using adjacency arrays. There are also scripts in this folder to help run the code on different input files. To obtain the results from the paper, you need to point them to the malicious datasets used in the paper (./../../datasets/malicious/dataset_{N}.dat)

The "remove_subsequences" folder contains a program that looks for sequences and subsequences, and removes all longer sequences that contain the subsequences found. Only the shortest subsequence is stored therefore.

*** HOW TO RUN ***

1. The benign test:

   $ ./run_tracer_cpu_mt_benign.sh
      --> will show accepted arguments
   
Allows execution of the benign test, and uses either of the two malicious datasets as signature databases.

2. The throughput test:

   $ ./run_tracer_cpu_mt.sh
      --> will show accepted arguments
   
Allows execution of the throughput test (3 input scenarios, 2 malicious datasets).

3. The malicious test (non-processed malicious signature datasets, with subsequences present):

   $ ./run_tracer_cpu_mt_malicious.sh
      --> will show accepted arguments
   
Allows execution of the malicious test (both 20/80 and 80/20 scenarios).

4. The malicious subsequence-filtered test (processed malicious signature datasets, with no subsequences present, about 5,331 signatures):

   $ ./run_tracer_cpu_mt_malicious_nosub.sh
      --> will show accepted arguments
   
Allows execution of the malicious subsequence-filtered test (both 20/80 and 80/20 scenarios).

