The original dataset may be downloaded from https://ieee-dataport.org/open-access/malware-analysis-datasets-api-call-sequences. 

It comes in the form of a large CSV file (about 17.9 MB), which had been processed further to
a) determine the dictionary size,
b) determine the number of unique API sequences and
c) produce an integer-encoded list of API sequences to use for the experimental parts inside the paper.

To reduce size of this repository, the original CSV file named "dynamic_api_call_sequence_per_malware_100_0_306.csv" (present in the archive that may be downloaded from the link above) has not been included, but may be downloaded separately and placed in the same folder "dataset_2".

All the processing scripts (Python and bash) used for this process are present in the "dataset_2" folder.