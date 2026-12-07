"""Layer 3 detection pipeline for the 5-minute WegenerNet BD data.

Modules, in the order the data flows through them:

- ``common``      configuration, paths, hashing, logging
- ``data``        14-day episodes and the train / calibration / validation / test split
- ``attacks``     5-minute attack generator and injector (15 standard + 2 extra families)
- ``reference``   everything learned from nominal 2022 data (scales, kriging, climatology)
- ``features``    causal feature tensor and unsupervised detector scores
- ``models``      supervised training set, Extra Trees / HistGB / Isolation Forest
- ``calibration`` empirical tails (pooled or per season) -> p-values
- ``decision``    alarm rules (direct / hybrid confirmation, union with unsupervised)
- ``metrics``     point, event, family and false-alarm metrics
- ``stages``      the runnable steps, each cached on disk
- ``live``        snapshot-by-snapshot scorer used for latency and the demo

See docs/PIPELINE5.md for the full description.
"""
