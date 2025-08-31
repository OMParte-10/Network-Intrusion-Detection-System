from nidspy.utils import ts_ns
def test_ts_ns():
    assert isinstance(ts_ns(), int)
