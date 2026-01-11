The original dataset may be downloaded from https://ocslab.hksecurity.net/apimds-dataset. 

It comes in the form of a large CSV file (about 112.7 MB), which had been processed further to
a) determine the dictionary size,
b) determine the number of unique API sequences and
c) produce an integer-encoded list of API sequences to use for the experimental parts inside the paper.

To reduce size of this repository, the original CSV file named "malware_API_dataset.csv" (present in the archive that may be downloaded from the link above) has not been included, but may be downloaded separately and placed in the same folder "dataset_1".

All the processing scripts (Python and bash) used for this process are present in the "dataset_1" folder.