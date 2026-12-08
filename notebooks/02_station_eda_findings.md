# 02 · EDA findings: virtual stations

Summary of the observations in each section of `02_station_eda.ipynb`.

Data: WegenerNet L2 BD v8.0, 5-min steps, 2022-01-01 to 2024-12-31, 155 virtual stations × 3 variables (T at 300 m reference altitude, RH, Precip). The stations are grid pixels interpolated from about 150 real stations; they are not measurements taken at those points.

---

## 1 · What we have

### 1.1 · Archive and splits
- Loaded array: 315,648 steps × 155 stations × 3 variables, 0.59 GB.
- Splits: train = 2022 (365 days, 0 missing), development = 2023 (365 days, 11 missing), test = 2024 (366 days, 4 missing). The detector splits development into calibration and validation: alternating two-week blocks, so both cover every season.
- 15 day files are missing in total, all in 2023 and 2024. 2022 is complete.
- The "5-min steps" column includes missing days, which are stored as NaN rows.
- Each split boundary is off by one step, because splits are assigned by interval start while the day files are labelled by interval end. The 2021-12-31 23:55 step falls in no split, which is why test has 105,407 steps instead of 105,408.
- Train and test have no NaN outside the missing days. Development has 11,780 more NaN values. Of these, 10,695 come from 23 corrupt timestamps on 2023-03-11. The remaining 1,085 are scattered.

### 1.2 · Station map
- There are 176 candidates (a 16 × 11 grid with 1.5 km spacing). 155 are kept and 21 dropped.
- Rule: keep a station if min over (T, RH, Precip) of the share of 2022 steps with QGrid = 0 is at least 0.5.
- The dropped stations fall inside the grey patches masked independently in `01_raw_data_quality`: a large north-centre patch and a smaller eastern one. The two methods agree.
- Clean shares fall into separate groups: 13 stations at 0.00, 8 between 0.43 and 0.50, none between 0.50 and 0.64, and 155 between 0.64 and 0.79. Any threshold between 0.50 and 0.64 keeps the same stations.
- Precip is the limiting variable for kept stations: its clean share has a median of about 0.73, while T and RH are at least 0.97.
- QGrid is continuous from 0 to 2 in steps of 1/128. "Clean" is therefore the strictest possible definition.

### 1.3 · Coverage calendar
- 2022 is fully covered.
- 2023 is missing 11 days between late May and late October. 2023-03-11 is partial (corrupt timestamps).
- 2024 is missing 4 days (31 Mar, 19 Apr, 9 Jun, 13 Oct).
- The gaps are single days or 2-day blocks, never long outages.

### 1.4 · One station, a few rows
- Sample: 15 Jul 2022 at about 14:30 UTC. Rain starts, T falls from about 19.7 to 18.1 °C, and RH rises from 79 to 92 %. All QGrid values are 0.
- The physical response to rain shows clearly at 5-min resolution.

---

## 2 · Values

### 2.1 · Summary per split
- T: mean 10.7 °C in 2022 and 2023, 11.5 °C in 2024 (the warmest year). Range is −12.4 to 36.0 °C.
- RH: median 85–89 %. 2023 is the most humid (median 88.9 %). p99 = 100 in every split.
- Precip: 89–95 % of steps are zero. Mean is 0.006–0.010 mm per 5 min, and the maximum is 16.5 mm per 5 min. 2023 is the wettest year.
- Each split is a full year. Within a year, levels and spread move strongly with the season: calibrate thresholds per season or month, not globally.

### 2.2 · Distributions per year
- T is bimodal, with peaks near 0–3 °C (winter) and 12–17 °C (warm season). The three years overlap closely, and 2024 has a heavier warm tail.
- RH has a large spike at 100 % (about 30 % density in the top bin) and a long left tail down to about 15 %.
- Precip (non-zero values) is close to a power law across 4 orders of magnitude. The first bins are discrete steps (about 0.002–0.005 mm), so small amounts are quantized.
- The shape of each distribution is stable across years.

### 2.3 · Physical bounds
- T has no values outside [−35, 45] °C.
- RH stays within [0, 100]. 14.4 % of values are exactly 100 (saturation, fog or rain).
- Precip exceeds the 15 mm per 5 min bound 6 times (max 16.45). These are probably real extreme convective rain, not errors, so the bound is slightly too tight.
- 93.7 % of Precip values sit at the lower bound (0).
- Bound checks alone would catch almost nothing in clean data. They are a last line of defence, not a detector.

### 2.4 · Precipitation: zeros, spells, intensity
- The wet-step share varies widely by month and year. Examples: Jan 2023 at about 14 %, Jan 2022 at about 2 %, Sep 2024 at about 14 %, Sep 2023 at about 3.5 %.
- Wet spells: median 5 min, p90 40 min, p99 200 min, max 950 min (about 16 h).
- Dry spells: median 25 min, p90 about 12 h, p99 about 84 h, max about 807 h (34 days).
- Intensity: median 0.67 mm/h, p99 15.5 mm/h, max 196 mm/h.
- Rain is intermittent and heavy-tailed. Persistence and spell models need to be zero-inflated.

---

## 3 · Time

### 3.1 · Area mean, three years
- T follows a clear annual cycle from about 0 °C (Dec–Jan) to about 21–23 °C (Jul–Aug). 2024 summer is the warmest.
- RH is lowest in spring: there is a sharp dip to about 55 % in March 2022. RH is highest in Nov–Jan, at 90–97 %.
- Daily precipitation is spiky. The largest area-mean days are about 75 mm (Aug 2023, development) and about 53 mm (Sep 2024, test).
- Validation contains the most extreme rain events (August 2023).

### 3.2 · Daily cycle per month
- T peaks at about 11–14 UTC (13–16 local time), most strongly in Jun–Aug. In winter the daily range is small.
- RH mirrors T: the minimum is at midday and the maximum at night. The midday dip is deepest in Mar–Apr.
- Precip shows an afternoon convective maximum (about 14–16 UTC) in May–Aug and no clear daily cycle in winter.
- Time of day is an important feature: a "normal" value depends on both hour and month.

### 3.3 · Months per year
- T medians per month agree within about 2–3 °C across years. Larger outliers: Jan 2023 was warm, Apr 2024 warm, May 2023 cool.
- RH varies more between years: March 2022 was very dry (median about 56 %), Dec 2022 very humid (about 99 %).
- Daily precipitation per month is highly variable. The wettest months are May 2024, Jun 2023 and Sep 2024.
- Spread between years for the same month is of the same order as spread between neighbouring months, so a single training year cannot capture all normal conditions.

### 3.4 · Step-to-step changes, 5 min vs 30 min
| | 5 min p99 | 30 min p99 | max 5 min |
|---|---|---|---|
| T (°C) | 0.62 | 2.25 | 4.8 |
| RH (%) | 3.8 | 9.9 | 37.2 |
| Precip (mm) | 0.09 | 0.67 | 14.7 |
- 5-min changes are much narrower, which makes jump detection tighter at 5 min.
- The tails are heavy, with rare large natural jumps such as gust fronts and rain onset. A fixed jump threshold will produce false alarms.

### 3.5 · Autocorrelation
- T and RH: autocorrelation stays above 0.9 for the first 3 hours, with a strong 24-hour periodicity (lag 24 h: T ≈ 0.95, RH ≈ 0.76).
- Precip: autocorrelation falls to about 0.5 at 10 min, about 0.2 at 25 min and about 0.1 at 1 h, with no daily periodicity.
- T and RH are highly predictable from their recent past, so residual-based detectors work well for them. Precip is barely predictable from its own past and needs spatial cross-checks.

### 3.6 · Natural flatlines
- T: runs of identical values are short (p99 20 min, max 45 min). A T flatline of 1 hour or more is not natural.
- RH: long runs are common (p99 about 17 h, max about 7.5 days). 14 % of station-steps are in runs of at least 30 min, almost all at 100 % saturation.
- Precip (non-zero values): p99 25 min, max 205 min.
- A stuck-sensor rule works for T. For RH it must exclude 100 %, or it will trigger constantly.

### 3.7 · What 30-min averaging hides
- Storm day (15 Jul 2022): a 5-min rain peak of about 68 mm/h becomes about 24 mm/h at 30 min. The T drop and RH jump are smoothed into steps.
- A 10-min T spike becomes larger than a normal p99 step change at 5 min once δ is about 0.6 °C or more. At 30 min, even δ = 5 °C stays below the p99 (ratio about 0.74).
- Short spike attacks can be detected at 5 min and almost disappear at 30 min. This supports working at 5-min resolution.

---

## 4 · Space

### 4.1 · Station climatology, 2022
- Mean T ranges from 10.2 to 11.3 °C, about 1 °C across the area. It is warmest in the south-centre and coolest in the west and north-west. This variation remains even after adjusting to a 300 m reference altitude.
- Mean RH ranges from 76 to 82 %, a patchy pattern that is not simply the inverse of T.
- 2022 precipitation ranges from about 600 to 850 mm, highest in the south-west.
- These spatial differences are small and smooth. Per-station baselines help, but neighbours are very similar.

### 4.2 · Correlation vs distance
- Raw series: T correlation stays above 0.994 at all distances, RH above 0.96, and Precip drops from about 0.97 at 1.5 km to about 0.42 at 20 km or more.
- Anomalies (area mean removed): all three variables reach zero correlation at about 8–10 km and become negative (about −0.5) at 20 km or more. The negative part comes from removing the area mean, not from the weather.
- Raw correlation is dominated by the shared weather. The useful spatial signal is local, within about 5 km, which is about 3 grid steps.
- Some of this smoothness is created by the interpolation, because neighbouring pixels share source stations.

### 4.3 · Neighbour residual
- Residual = value minus the median of the 6 nearest stations. For T, |r| has p50 0.12 °C and p99 1.2 °C. For RH, p50 0.7 % and p99 10 %. For Precip, p50 0 and p99 0.05 mm.
- T and RH residuals are symmetric with Laplace-like tails. Precip residuals are a spike at 0 with wide shoulders, caused by rain-cell edges.
- Residual spread is highest in the centre and south of the area and lowest at the edges and corners. The correlation between residual std and neighbour distance is negative (−0.13 to −0.21). This probably comes from smoother interpolation near the edge of the network.
- A per-station threshold is needed: one global threshold would be too loose at the edges and too strict in the centre.

### 4.4 · Variables together
- T vs RH: RH is bounded above by 100 %, and RH falls as T rises. The overall correlation is −0.42.
- RH when raining: about 75 % of rainy steps have RH of at least 99 %. Dry steps span the whole range.
- Hourly changes: ΔT and ΔRH have a correlation of −0.82, a strong physical coupling. The levels and ΔPrecip are only weakly related (|r| < 0.15).
- Joint rules are useful: "rain with low RH" and "ΔT and ΔRH with the same sign" are both physically unlikely. An attack that changes only one variable breaks the ΔT/ΔRH coupling.

---

## 5 · Quality flags on kept stations

### 5.1 · Share of QGrid > 0 per month
- T and RH are almost always clean: 0.4–1.5 % flagged for T and 2.5–3.2 % for RH.
- Precip flags are strongly seasonal: 50–75 % flagged in Nov–Feb and 2–5 % in summer. A probable cause is unheated gauges or snow and frost in winter (not confirmed).
- The yearly flagged share for Precip is 27 % (2022), 25 % (2023) and 24 % (2024).
- The winter Precip data at kept stations is still mostly flagged. Winter precipitation is the least reliable part of the dataset.

### 5.2 · Do flagged values look different?
| | clean |r| p90 | flagged |r| p90 |
|---|---|---|
| T | 0.49 | 0.72 |
| RH | 3.8 | 7.5 |
| Precip | 0.000 | 0.000 |
- Flagged T and RH values disagree more with their neighbours: about 1.5× the p90 for T, about 2× for RH and about 3× the p50 for RH.
- Flagged Precip does not look different, because flags are mostly winter, dry, zero values.
- QGrid > 0 carries real information for T and RH, so it can serve as a weak, noisy label or a feature. It should not be used as ground truth for attacks.

---

## 6 · Shift between years

### 6.1 · Monthly mean per year
- T: all years follow the same curve. 2024 is warmer in Feb–Apr and Jul–Aug.
- RH: 2022 is drier in spring and summer (Mar 2022 is the outlier at 57 %). 2023 is more humid in Jul–Sep.
- Precip: monthly totals vary several-fold from year to year (for example September: 2022 about 100 mm, 2023 about 27 mm, 2024 about 190 mm).

### 6.2 · Distribution distance to 2022
- KS statistic: T 0.03 (2023) and 0.04 (2024). RH 0.07 and 0.05. Precip 0.04 and 0.09.
- Mean shift vs 2022: T +0.0 °C (2023) and +0.8 °C (2024). RH +3.4 % and +2.5 %. Precip (non-zero values) +2 % and +17 %.
- The shifts are small in distribution shape but systematic in level. 2024 (test) is the furthest from train.

### 6.3 · Station means, 2022 vs 2024
- T: every station is about 0.75–0.8 °C warmer in 2024. The points lie on a line parallel to the diagonal, so the shift is uniform and the station ranking is preserved.
- RH: every station is about 2–3 % more humid in 2024, again a uniform offset.
- Precip: totals rise from about 600–850 mm to about 750–1000 mm, with much more scatter. The rain pattern changes from year to year.
- Detectors based on absolute levels trained on 2022 will be biased on 2024. Features relative to neighbours or to the area cancel this shift. Static per-station offsets learned in 2022 still apply.

---

## Overall takeaways

1. Work at 5 min. Short spikes and jumps are only visible at that resolution (3.4, 3.7).
2. T and RH are smooth and predictable. Temporal residuals and the ΔT/ΔRH coupling are strong detectors for them (3.5, 4.4).
3. Precip is intermittent and heavy-tailed. Use spatial checks and zero-aware models (2.4, 3.5, 4.3).
4. Spatial detection should be local (within about 5 km) with per-station thresholds (4.2, 4.3).
5. Use relative features to resist the warmer, wetter 2024 test year (6.x).
6. Treat winter Precip and RH = 100 % as special cases (3.6, 5.1).
7. QGrid is a weak quality signal, not an attack label (5.2).
