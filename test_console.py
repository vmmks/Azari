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
        self.root = Path(self.temp.name)/"azari"
        self.root.mkdir()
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

    def test_select_profile_by_number_and_cancel(self):
        self.profile('main','iran',24443,19090)
        self.profile('second','foreign',24444,20001)
        with patch.object(menu,'ask',return_value='2'):
            self.assertEqual(menu.choose_profile('Edit tunnel','main'),'second')
        with patch.object(menu,'ask',return_value='0'):
            self.assertIsNone(menu.choose_profile('Delete tunnel','main'))

    def test_edit_preserves_identity_and_other_profile(self):
        main=self.profile('main','foreign',24443,20001)
        second=self.profile('second','foreign',24444,20001)
        original=(main/'config.json').read_bytes()
        for f in menu.CREDENTIALS[1:]:
            (second/f).write_text(f)
        with patch.object(menu,'ask',side_effect=['127.0.0.1','24444','2053','16','512','Y']),patch.object(menu,'after_change') as changed:
            menu.edit_tunnel('second')
        changed.assert_called_once_with(second,'azari@second.service')
        self.assertEqual(menu.config(second)['service'],2053)
        self.assertEqual((main/'config.json').read_bytes(),original)
        for f in menu.CREDENTIALS[1:]:
            self.assertEqual((second/f).read_text(),f)

    def test_delete_requires_exact_confirmation(self):
        p=self.profile('main','foreign',24443,20001)
        with patch.object(menu,'ask',return_value='YES'),patch.object(menu,'run') as run:
            self.assertFalse(menu.archive(p,'azari@main.service'))
        self.assertTrue(p.exists())
        run.assert_not_called()

    def test_delete_archives_only_selected_profile(self):
        main=self.profile('main','iran',24443,19090)
        p=self.profile('second','iran',24444,19091)
        (p/'local.key').write_text('test key')
        with patch.object(menu,'ask',return_value='DELETE second'),patch.object(menu,'run') as run:
            self.assertTrue(menu.archive(p,'azari@second.service'))
        run.assert_called_once_with('systemctl','disable','--now','azari@second.service')
        self.assertFalse(p.exists())
        self.assertTrue(main.exists())
        self.assertEqual(menu.profiles(),['main'])
        archive=self.root.parent/'azari-archive'
        self.assertEqual(archive.stat().st_mode & 0o777,0o700)
        self.assertEqual((next(archive.iterdir())/'local.key').read_text(),'test key')

    def test_delete_does_not_move_profile_when_stop_fails(self):
        p=self.profile('main','foreign',24443,20001)
        with patch.object(menu,'ask',return_value='DELETE main'),patch.object(menu,'run',side_effect=menu.sp.CalledProcessError(1,'systemctl')):
            with self.assertRaises(menu.sp.CalledProcessError):
                menu.archive(p,'azari@main.service')
        self.assertTrue(p.exists())

    def test_menu_order(self):
        items = [item for _,_,group in menu.MENU_GROUPS for item in group]
        self.assertEqual([key for key,_ in items],[str(i) for i in range(1,15)])
        self.assertEqual(items[0],('1','Install / create tunnel'))
        self.assertEqual(items[1],('2','Edit tunnel'))
        self.assertEqual(items[2],('3','Delete tunnel'))
        self.assertEqual(items[-1],('14','Update menu'))

    def test_new_menu_dispatch(self):
        self.profile('main','iran',24443,19090)
        unit='azari@main.service'
        with patch.object(menu.os,'getuid',return_value=0),patch.object(menu.os,'umask'),patch.object(menu.sys,'argv',['azari']),patch.object(menu,'banner'),patch.object(menu,'pause'),patch.object(menu,'ask',side_effect=['1','2','3','7','14','0']),patch.object(menu,'choose_profile',return_value='main'),patch.object(menu,'new_tunnel',return_value=None) as new,patch.object(menu,'edit_tunnel') as edit,patch.object(menu,'archive',return_value=False) as delete,patch.object(menu,'apply') as apply,patch.object(menu,'update_menu') as update:
            menu.main()
        new.assert_called_once_with()
        edit.assert_called_once_with('main')
        delete.assert_called_once_with(self.root/'main',unit)
        apply.assert_called_once_with(self.root/'main',unit)
        update.assert_called_once_with()



    def test_auto_addresses(self):
        for i in (1,2):
            p=self.root/f'tunnel-{i}'
            with patch('builtins.input',side_effect=['1','','','','','','']),patch.object(menu,'identity'),patch.object(menu,'available_port',return_value=True):
                self.assertTrue(menu.configure(p))
            self.assertEqual(menu.endpoint(menu.config(p)),f'127.10.10.{i}:19090')

    def test_local_conflict(self):
        self.profile('main','iran',24443,19090)
        with patch('builtins.input',side_effect=['1','24444','127.0.0.1','19090']),patch.object(menu,'available_port',return_value=True):
            with self.assertRaisesRegex(ValueError,'conflicts'):
                menu.configure(self.root/'new')

    def test_loopback_only(self):
        import azari
        for validator in (menu.loopback,azari.loopback):
            for bad in ['0.0.0.0','8.8.8.8','localhost','::1',None]:
                with self.assertRaises(ValueError):
                    validator(bad)

    def test_legacy_edit(self):
        p=self.profile('main','iran',24443,19090)
        with patch('builtins.input',return_value=''):
            self.assertFalse(menu.configure(p))
        self.assertEqual(menu.endpoint(menu.config(p)),'127.0.0.1:19090')
        with patch('builtins.input',side_effect=['','127.10.10.7','','','','']),patch.object(menu,'available_port',return_value=True):
            self.assertTrue(menu.configure(p))
        self.assertEqual(menu.endpoint(menu.config(p)),'127.10.10.7:19090')


if __name__=='__main__':
    unittest.main()
