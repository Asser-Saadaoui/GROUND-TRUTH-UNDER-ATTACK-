"""Layer 3: the anomaly detector for the 5-minute WegenerNet station data.

Modules, in the order the data flows through them:

- ``common``        configuration, paths, hashing, logging
- ``data``          14-day episodes and the train / calibration / validation / test split
- ``attacks``       the false-data attacks used for training and testing (15 standard + 2 extra families)
- ``reference``     everything learned from nominal 2022 data (scales, kriging, climatology)
- ``ops``           causal operations on (time, station) arrays
- ``features``      causal feature tensor and unsupervised detector scores
- ``models``        supervised training set, Extra Trees / HistGB / Isolation Forest
- ``calibration``   empirical tails (pooled, seasonal or rolling) -> p-values
- ``network_check`` the whole network against independent GeoSphere stations
- ``decision``      alarm rules (direct / hybrid confirmation, union with unsupervised)
- ``metrics``       point, event, family and false-alarm metrics
- ``stages``        training and evaluation, each stage cached on disk (``python -m core.detection.stages all``)
- ``live``          snapshot-by-snapshot scorer, identical to batch scoring
- ``detector``      run time: the Layer 2 hand-off in, rows for Layer 4 out

See docs/layer3-detection.md for the full description.
"""
