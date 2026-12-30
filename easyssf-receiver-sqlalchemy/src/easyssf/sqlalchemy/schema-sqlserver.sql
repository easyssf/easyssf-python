-- easyssf receiver, the schema for Microsoft SQL Server: what the migrations under migration/ lead to, for an
-- installation that creates its tables by hand. Text is NVARCHAR, which keeps all of Unicode. The identifiers
-- (ISSUER, JTI, ID) have a binary collation, as the default one takes A for a, and hold a character more than
-- elsewhere: the stores write each with '|' behind it, as SQL Server compares text without its trailing spaces in
-- every collation, and "a" and "a " would be one key. Whoever reads or writes these tables by other means has to
-- do the same. The primary keys are not clustered: a clustered key may be 900 bytes long, which two identifiers
-- exceed.
-- With another table prefix, replace EASYSSF_ throughout.

CREATE TABLE EASYSSF_PROCESSED_SET (
    ISSUER NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    JTI NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    STATE NVARCHAR(16) NOT NULL,
    STATE_CHANGED_AT BIGINT NOT NULL,
    CONSTRAINT EASYSSF_PROCESSED_SET_PK PRIMARY KEY NONCLUSTERED (ISSUER, JTI)
);
CREATE INDEX EASYSSF_PROCESSED_SET_IX1 ON EASYSSF_PROCESSED_SET (STATE_CHANGED_AT);

CREATE TABLE EASYSSF_REVOCATION (
    KIND NVARCHAR(16) NOT NULL,
    ISSUER NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    ID NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    REVOKED_AT BIGINT NOT NULL,
    EXPIRES_AT BIGINT NOT NULL,
    CONSTRAINT EASYSSF_REVOCATION_PK PRIMARY KEY NONCLUSTERED (KIND, ISSUER, ID)
);
CREATE INDEX EASYSSF_REVOCATION_IX1 ON EASYSSF_REVOCATION (EXPIRES_AT);

CREATE TABLE EASYSSF_POLL_ACK (
    ISSUER NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    JTI NVARCHAR(256) COLLATE Latin1_General_100_BIN2 NOT NULL,
    ERROR_CODE NVARCHAR(64),
    ERROR_DESCRIPTION NVARCHAR(1024),
    RECORDED_AT BIGINT NOT NULL,
    CONSTRAINT EASYSSF_POLL_ACK_PK PRIMARY KEY NONCLUSTERED (ISSUER, JTI)
);
CREATE INDEX EASYSSF_POLL_ACK_IX1 ON EASYSSF_POLL_ACK (RECORDED_AT);
