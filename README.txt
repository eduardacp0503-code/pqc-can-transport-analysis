Reproducibility package (standard library only, Python 3) - release v1.3

  python3 can_pqc_model.py
      -> frame counts and bus times of the artifacts, data-rate sweep, illustrative case,
         and the comparison with the measured exchanges on classical CAN
  python3 -I can_rta_sim.py --runs 100 --horizon 5 --out results.json
      -> the 45 scenarios with synthetic background traffic (fixed seeds); results.csv is the same data
  python3 can_hcrl_sim.py --trace normal_run_data.txt --runs 20 --out results_hcrl.json
      -> replay of a recorded vehicle trace; results_hcrl.csv is the same data
  python3 can_jcs_ext.py --trace normal_run_data.txt --out results_jcs.json
      -> sensitivity checks and extensions (about 1-2 min on a laptop):
         20 independent message sets; classical artifacts (ECDH / ECDSA P-256);
         release jitter (0.5, 1, 2 and 5 ms) and transmission errors, with a jittered simulation;
         a second traffic profile with shorter periods and mixed deadlines (bound only, with
         the 800 B key also fragmented into 64 / 256 B CAN XL frames); ISO-TP over CAN FD (STmin counted
         from the end of one consecutive frame to the start of the next; keys ending in _start_to_start
         give the other reading);
         analytical composition of an ML-KEM-512 + ML-DSA-44 handshake in which both nodes sign;
         largest admissible CAN XL frame (frame_rule) and its agreement with the bound, with the number of cases whose frame respects the rule, of those with a miss, and of those that are
         trivial by construction (64 B fragments over a 64 B bulk frame) (rule_check); completion bound and simulated completion
         time of the three handshake messages (frames at their real size) under control load, 20 runs of 5 s
         per set (about 100 completions per message), median and largest, paired with mean and largest
         computation (handshake_load); misses vs. the rate and the priority of the
         three messages as sporadic streams (rate);
         release jitter estimated from the recorded trace, with the bound recomputed with and without the
         artifact (hcrl)

can_hcrl_sim.py and the "hcrl" part of can_jcs_ext.py need the attack-free trace
"normal_run_data.txt" of the HCRL Car-Hacking dataset (Song, Woo and Kim, Vehicular
Communications 21, 100198, 2020), which is not redistributed here:
https://ocslab.hksecurity.net/Datasets/car-hacking-dataset
Without it, can_jcs_ext.py still runs and writes "hcrl": null.
Run the scripts from this folder (can_hcrl_sim.py and can_jcs_ext.py import the others).

Traffic in can_rta_sim.py is synthetic; can_hcrl_sim.py replays a recorded classical-CAN trace
mapped onto CAN FD and CAN XL frames. No result comes from a physical CAN FD or CAN XL bus.
The computation times in the handshake composition are values reported in the literature
(constants COMP in can_jcs_ext.py, with their sources), not measurements of this package.

v1.3 corrects the worst-case dynamic stuff bits of CAN FD frames of up to 16 B (8 B control
messages): v1.2 used s = floor((17+8n)/4) - 4, one bit short; v1.3 uses floor((21+8n)/4) - 4,
as for longer frames, because dynamic stuffing ends with the data field (can_rta_sim.py, fd_bits;
can_pqc_model.py, 8 B frame). All results were regenerated. Only results on CAN FD change
(CAN XL and classical CAN frames are unaffected); the output of can_pqc_model.py is unchanged.
v1.3 also adds release jitters of 2 and 5 ms to the jitter sweep and the split of the admissible
cases of rule_check (admissible_by_frame, admissible_informative).
v1.2 added can_jcs_ext.py and results_jcs.json; the v1.1 files were unchanged.
v1.1 added can_hcrl_sim.py, results_hcrl.json and results_hcrl.csv.
