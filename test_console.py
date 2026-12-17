import json
import os
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import menu


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.mock = patch.object(menu,'ROOT',self.root)
        self.mock.start()
        self.addCleanup(self.mock.stop)
        self.addCleanup(self.temp.cleanup)
    
    def profile(self,name,role,port,service):
        p = self.root/name
        p.mkdir()
        (p/'config.json').write_text(json.dumps(dict(role=role,host='127.0.0.1' if role=='foreign' else '',port=port,service=service,pool=16,limit=512)))
        return p

    def test_iran_port_reservation(self):
        self.profile('main','iran',24443,19090)
        self.profile('out','foreign',24444,20001)
        self.assertEqual(menu.reserved_ports(self.root/'new'),{24443:'main',19090:'main'})
        self.assertEqual(menu.reserved_ports(self.root/'main'),{})
    
    def test_duplicate_iran_port_rejected(self):
        self.profile('main','iran',24443,19090)
        with patch.object(menu,'ask',side_effect=['1','24443','19091']):
            with self.assertRaisesRegex(ValueError,'reserved'):
                menu.configure(self.root/'second')

    def test_foreign_target_shared(self):
        self.profile('main','foreign',24443,20001)
        p=self.root/'second'
        with patch.object(menu,'ask',side_effect=['2','another.example','24443','20001','16','512','Y']),patch.object(menu,'identity'):
            self.assertTrue(menu.configure(p))
        self.assertEqual(menu.config(p)['service'],20001)
        self.assertEqual(menu.config(p)['host'],'another.example')
        
    def test_no_change_does_not_rewrite(self):
        p=self.profile('main','foreign',24443,20001)
        before=(p/'config.json').stat().st_mtime_ns
        with patch.object(menu,'ask',side_effect=['127.0.0.1','24443','20001','16','512']):
            self.assertFalse(menu.configure(p))
        self.assertEqual((p/'config.json').stat().st_mtime_ns,before)

    def test_pending_saved_after_start(self):
        p=self.profile('main','foreign',24443,2053)
        for f in menu.CREDENTIALS:
            (p/f).touch()
        now=time.time()
        started_monotonic=int((time.monotonic()-60)*1e6)
        info={'ActiveState':'active','MainPID':'0','ExecMainStartTimestampMonotonic':str(started_monotonic)}
        self.assertEqual(menu.settings_state(p,'azari@main.service',info),'pending')
        for f in menu.CREDENTIALS:
            os.utime(p/f,(now-120,now-120))
        self.assertEqual(menu.settings_state(p,'azari@main.service',info),'time-current')
        self.assertEqual(menu.settings_state(p,'azari@main.service',{}),'inactive')
    
    def test_credential_snapshot_detects_change(self):
        p=self.profile('main','foreign',24443,20001)
        loaded=self.root/'snapshot'
        loaded.mkdir()
        for f in menu.CREDENTIALS:
            if not (p/f).exists():
                (p/f).write_text('test-fixture')
            (loaded/f).write_bytes((p/f).read_bytes())
        info={'ActiveState':'active','MainPID':'1234'}
        with patch.object(menu,'credential_directory',return_value=loaded):
            self.assertEqual(menu.settings_state(p,'azari@main.service',info),'applied')
            c=menu.config(p)
            c['service']=2053
            (p/'config.json').write_text(json.dumps(c))
            self.assertEqual(menu.settings_state(p,'azari@main.service',info),'pending')

    def test_apply_restarts_only_selected(self):
        p=self.profile('main','foreign',24443,2053)
        for f in menu.CREDENTIALS:
            (p/f).touch()
        with patch.object(menu,'service_info',return_value={'ActiveState':'active'}),patch.object(menu,'cert_status',return_value='valid date'),patch.object(menu,'ask',return_value='Y'),patch.object(menu,'run') as run,patch.object(menu.time,'sleep'),patch.object(menu,'settings_state',return_value='applied'):
            self.assertTrue(menu.apply(p,'azari@main.service'))
        run.assert_called_once_with('systemctl','restart','azari@main.service')
    
    def test_deferred_apply_does_not_restart(self):
        p=self.profile('main','foreign',24443,2053)
        for f in menu.CREDENTIALS:
            (p/f).touch()
        with patch.object(menu,'service_info',return_value={'ActiveState':'active'}),patch.object(menu,'cert_status',return_value='valid date'),patch.object(menu,'ask',return_value='n'),patch.object(menu,'run') as run:
            self.assertFalse(menu.apply(p,'azari@main.service'))
        run.assert_not_called()


if __name__=='__main__':
    unittest.main()
