EXTENSION = paymos
DATA = sql/paymos--1.0.0.sql
DOCS = doc/paymos.md
REGRESS = paymos

PG_CONFIG = pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
