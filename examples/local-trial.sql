-- Trial data for docker-compose.
CREATE ROLE scanner LOGIN PASSWORD 'scanner' IN ROLE filescan_app;
INSERT INTO filescan.scan_path (code, incoming_path, clean_path, rejected_path)
VALUES ('demo', '/data/uploads/demo/incoming', '/data/uploads/demo/clean', '/data/uploads/demo/rejected');
SELECT filescan.publish_config();
CREATE ROLE status_api LOGIN PASSWORD 'status_api' IN ROLE filescan_api;
