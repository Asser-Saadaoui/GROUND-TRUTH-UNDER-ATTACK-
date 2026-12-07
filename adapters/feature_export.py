"""Layer 2 export: full FeatureWindows, compact CSV rows and lineage, written from the same objects."""
import csv
import gzip
import json
from contextlib import ExitStack


class FeatureExport:
    def __init__(self, directory, compresslevel=6):
        self.directory = directory
        self.stack = ExitStack()
        self.full = self.stack.enter_context(gzip.open(directory/'windows.jsonl.gz','wt',compresslevel=compresslevel,encoding='utf-8',newline='\n'))
        self.compact = self.stack.enter_context(gzip.open(directory/'compact.csv.gz','wt',compresslevel=compresslevel,encoding='utf-8',newline=''))
        self.lineage = self.stack.enter_context(gzip.open(directory/'lineage.jsonl.gz','wt',compresslevel=compresslevel,encoding='utf-8',newline='\n'))
        self.writer = None
        self.rows = 0
        self.missing = {}
        self.schema = None

    def write(self, window, row, lineage):
        if self.writer is None:
            self.writer = csv.DictWriter(self.compact,fieldnames=list(row),lineterminator='\n')
            self.writer.writeheader()
            units = {f.name:f.unit for g in (window.temporal_features,window.spatial_features) for f in g.values}
            self.schema = {'format':'CSV gzip UTF-8','null':'empty field','ordering':['timestamp','station_id'],
                'columns':[{'name':k,'type':('float64' if k in units else 'boolean' if k.endswith('__eligible') else 'string'),
                            'unit':units.get(k)} for k in row]}
        self.writer.writerow(row)
        self.full.write(window.model_dump_json()+'\n')
        self.lineage.write(json.dumps(compact_lineage(lineage),separators=(',',':'),allow_nan=False)+'\n')
        self.rows += 1
        for name,value in row.items():
            if value is None:
                self.missing[name] = self.missing.get(name,0)+1

    def close(self):
        self.stack.close()
        (self.directory/'compact-schema.json').write_text(json.dumps(self.schema,indent=2),encoding='utf-8')


def compact_lineage(lineage):
    """Replace each 288-slot history list by a range reference into the observation journal.

    Observations are unique per station, quantity and interval (the engine enforces it), so the
    history is fully given by its length, first and last id and the slots without an observation.
    """
    history = {}
    for name, ids in lineage['history'].items():
        history[name] = dict(slots=len(ids), first_id=ids[0] if ids else None, last_id=ids[-1] if ids else None,
                             missing_offsets=[i for i,v in enumerate(ids) if v is None])
    return {**lineage,'history':history,'history_reference_rule':'same_station_quantity_300s_range_ending_at_timestamp'}
