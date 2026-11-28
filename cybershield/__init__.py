"""CyberShield: predictive withdrawal-location intelligence for cybercrime complaints.

The package is split into four layers that mirror the problem statement's deliverables:

* ``cybershield.engine``  - predictive analytics engine (ranking, timing, hotspot forecast,
                            mule-network pattern detection)
* ``cybershield.alerts``  - alert rules, routing and multi-channel delivery
* ``cybershield.api``     - secure FastAPI backend for LEAs, banks and I4C
* ``web/``                - GIS risk heatmap dashboard and law-enforcement interface
"""

__version__ = "0.1.0"
