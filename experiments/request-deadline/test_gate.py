import unittest
from direct_fixture import DeadlineGate
class DeadlineTest(unittest.TestCase):
    def test_before_and_exact(self):
        g=DeadlineGate(100,50,10)
        self.assertTrue(g.permit(99,59));self.assertFalse(g.permit(100,60))
    def test_backward_wall(self):
        g=DeadlineGate(100,50,10)
        self.assertTrue(g.permit(40,59));self.assertFalse(g.permit(41,60))
    def test_forward_then_rewind(self):
        g=DeadlineGate(100,50,10)
        self.assertFalse(g.permit(101,20));self.assertFalse(g.permit(60,21))
    def test_already_expired(self):
        self.assertFalse(DeadlineGate(100,100,10).permit(80,11))
    def test_boot_rollback(self):
        g=DeadlineGate(100,50,10)
        self.assertTrue(g.permit(60,20));self.assertFalse(g.permit(61,19))
    def test_invalid_setup(self):
        for args in ((True,50,10),(-1,50,10),(100,50,-1),(100,50.0,10)):
            with self.assertRaises(ValueError):DeadlineGate(*args)
    def test_invalid_observation_sticky(self):
        g=DeadlineGate(100,50,10)
        self.assertFalse(g.permit("bad",12));self.assertFalse(g.permit(60,13))
if __name__=="__main__":unittest.main()
