from sbominator.worker import only_one


def test_periodic_job_runs_in_one_worker_at_a_time():
    with only_one("osv-scan") as first:
        with only_one("osv-scan") as second, only_one("group-sync") as other:
            assert first is True
            assert second is False  # another worker already has it
            assert other is True  # different jobs don't block each other
    with only_one("osv-scan") as again:
        assert again is True  # released when the job ended
