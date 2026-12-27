-- The advisories for Go now keep the functions with the problem: the next update must download
-- them again. Until then the old ones are still good to compare the versions.
UPDATE vuln_feeds SET etag = '' WHERE name = 'golang';
