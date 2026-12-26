"""Cancellation and publication checks for real offline imports, synthetic fixtures only."""
import contextlib
import io
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wirescope import cli, session as sm
from wirescope.session import SessionError, SessionStore, import_recording, ingest_session


class ImportCancellationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.destination = self.root / "result.wsdb"
        self.source = self.root / "fixture.jsonl"
        self.source.write_text('{"type":"fixture.one"}\n{"type":"fixture.two"}\n', encoding="utf-8")

    def snapshot(self):
        conn = sqlite3.connect(self.destination.as_uri() + "?mode=ro", uri=True)
        try:
            return tuple(conn.iterdump())
        finally:
            conn.close()

    def leftovers(self):
        return list(self.root.glob(".wirescope-import-*"))

    def assert_no_publication(self):
        for suffix in ("", "-wal", "-shm", "-journal"):
            self.assertFalse(Path(str(self.destination)+suffix).exists(),suffix)
        self.assertEqual(self.leftovers(),[])

    def test_ctrl_c_mid_ingest_publishes_no_new_db(self):
        original = sm.CorrelationEngine.observe_generic

        def interrupted(engine, event, **kwargs):
            if kwargs["source_index"] == 2:
                raise KeyboardInterrupt("SYNTHETIC_SECRET")
            self.assertFalse(self.destination.exists())
            return original(engine,event,**kwargs)

        with patch.object(sm.CorrelationEngine,"observe_generic",new=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                import_recording(str(self.source),str(self.destination))
        self.assert_no_publication()
        self.assertIn("fixture.two", self.source.read_text())

    def test_cooperative_cancel_after_first_record_publishes_nothing(self):
        stopped = False
        original = sm.CorrelationEngine.observe_generic

        def stop_after_first(engine, event, **kwargs):
            nonlocal stopped
            original(engine,event,**kwargs)
            stopped = True

        with patch.object(sm.CorrelationEngine,"observe_generic",new=stop_after_first):
            with self.assertRaisesRegex(sm.ImportCancelled,"cancelled"):
                import_recording(str(self.source),str(self.destination),cancel_requested=lambda:stopped)
        self.assert_no_publication()

    def test_har_snapshot_cleaned_when_parser_interrupted(self):
        source = self.root / "capture.har"
        source.write_text('{"log":{"entries":[]}}')
        observed = []

        def interrupt(snapshot):
            observed.append(Path(snapshot))
            self.assertTrue(observed[0].is_file())
            self.assertFalse(self.destination.exists())
            raise KeyboardInterrupt

        with patch("wirescope.analyzer.analyze_recording",side_effect=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                import_recording(str(source),str(self.destination))
        self.assertEqual(len(observed),1)
        self.assertFalse(observed[0].exists())
        self.assert_no_publication()

    def test_append_interrupt_during_result_construction_preserves_previous_db(self):
        import_recording(str(self.source),str(self.destination))
        before = self.snapshot()
        extra = self.root / "extra.jsonl"
        extra.write_text('{"type":"fixture.append"}\n')
        original = SessionStore.summary

        def interrupt(store):
            if not store.read_only:
                raise KeyboardInterrupt
            return original(store)

        with patch.object(SessionStore,"summary",new=interrupt):
            with self.assertRaises(KeyboardInterrupt):
                ingest_session(str(self.destination),str(extra))
        self.assertEqual(self.snapshot(),before)
        # A retry is still allowed, no phantom duplicate artifact.
        self.assertEqual(ingest_session(str(self.destination),str(extra))["imported_events"],1)

    def test_append_cooperative_cancel_immediately_before_commit_preserves_db(self):
        import_recording(str(self.source),str(self.destination))
        before = self.snapshot()
        extra = self.root / "extra.jsonl"
        extra.write_text('{"type":"fixture.append"}\n')
        stopped = False
        original = SessionStore.summary

        def prepare_result(store):
            nonlocal stopped
            result = original(store)
            if not store.read_only:
                stopped = True
            return result

        with patch.object(SessionStore,"summary",new=prepare_result):
            with self.assertRaisesRegex(sm.ImportCancelled,"cancelled"):
                ingest_session(str(self.destination),str(extra),cancel_requested=lambda:stopped)
        self.assertEqual(self.snapshot(),before)

    def test_sqlite_already_rolled_back_does_not_mask_keyboard_cancellation(self):
        def cancelled(engine,event,**kwargs):
            # SQLite may have rolled back its transaction on an interrupted
            # statement before Python gets control back.
            engine.store.connection.rollback()
            raise KeyboardInterrupt

        with patch.object(sm.CorrelationEngine,"observe_generic",new=cancelled):
            with self.assertRaises(KeyboardInterrupt):
                import_recording(str(self.source),str(self.destination))
        self.assert_no_publication()

    def test_append_missing_or_empty_destination_does_not_initialize_it(self):
        with self.assertRaisesRegex(SessionError,"does not exist"):
            ingest_session(str(self.destination),str(self.source))
        self.assert_no_publication()
        self.destination.write_bytes(b"")
        self.destination.chmod(0o644)
        mode=self.destination.stat().st_mode
        with self.assertRaisesRegex(SessionError,"empty session destination"):
            ingest_session(str(self.destination),str(self.source))
        self.assertEqual(self.destination.read_bytes(),b"")
        self.assertEqual(self.destination.stat().st_mode,mode)
        for suffix in ("-wal","-shm","-journal"):
            self.assertFalse(Path(str(self.destination)+suffix).exists())

    def test_existing_destination_rejected_without_any_change(self):
        import_recording(str(self.source),str(self.destination))
        previous = self.destination.read_bytes()
        with self.assertRaisesRegex(SessionError,"already exists"):
            import_recording(str(self.source),str(self.destination))
        self.assertEqual(self.destination.read_bytes(),previous)
        self.assertEqual(self.leftovers(),[])

    def test_create_if_absent_race_never_replaces_foreign_destination(self):
        import os
        original = os.link

        def racing_publish(temp,destination,*args,**kwargs):
            if Path(destination)==self.destination:
                self.destination.write_bytes(b"synthetic foreign file")
            return original(temp,destination,*args,**kwargs)

        with patch.object(sm.os,"link",new=racing_publish):
            with self.assertRaisesRegex(SessionError,"appeared"):
                import_recording(str(self.source),str(self.destination))
        self.assertEqual(self.destination.read_bytes(),b"synthetic foreign file")
        self.assertEqual(self.leftovers(),[])

    def test_preexisting_companion_rejected_without_touching_it(self):
        companion=Path(str(self.destination)+"-wal")
        companion.write_bytes(b"synthetic companion, not SQLite data")
        with self.assertRaisesRegex(SessionError,"companion"):
            import_recording(str(self.source),str(self.destination))
        self.assertEqual(companion.read_bytes(),b"synthetic companion, not SQLite data")
        self.assertFalse(self.destination.exists())
        self.assertEqual(self.leftovers(),[])

    def test_companion_created_during_publication_remains_but_new_link_removed(self):
        companion=Path(str(self.destination)+"-wal")
        original = os.link

        def racing_publish(temp,destination,*args,**kwargs):
            if Path(destination)==self.destination:
                companion.write_bytes(b"synthetic foreign companion")
            return original(temp,destination,*args,**kwargs)

        with patch.object(sm.os,"link",new=racing_publish):
            with self.assertRaisesRegex(SessionError,"companion"):
                import_recording(str(self.source),str(self.destination))
        self.assertFalse(self.destination.exists())
        self.assertEqual(companion.read_bytes(),b"synthetic foreign companion")
        self.assertEqual(self.leftovers(),[])

    def test_actual_source_rewrite_restored_bytes_still_rolls_back(self):
        initial = self.source.read_bytes()
        original = sm.CorrelationEngine.observe_generic
        original_info = self.source.stat()
        import_recording(str(self.source),str(self.destination))
        before = self.snapshot()
        extra = self.root / "next.jsonl"
        extra.write_bytes(initial+b'{"type":"third"}\n')

        def rewrite(engine,event,**kwargs):
            if kwargs["source_index"]==1:
                extra_before=extra.read_bytes()
                info=extra.stat()
                extra.write_bytes(extra_before.replace(b"third", b"four "))
                extra.write_bytes(extra_before)
                os.utime(extra,ns=(info.st_atime_ns,info.st_mtime_ns))
            return original(engine,event,**kwargs)

        with patch.object(sm.CorrelationEngine,"observe_generic",new=rewrite):
            with self.assertRaisesRegex(SessionError,"changed during ingest"):
                ingest_session(str(self.destination),str(extra))
        self.assertEqual(self.snapshot(),before)
        self.assertEqual(self.source.stat().st_mtime_ns,original_info.st_mtime_ns)

    def test_append_refuses_source_aliasing_sqlite_companion(self):
        import_recording(str(self.source),str(self.destination))
        before=self.destination.read_bytes()
        companion=Path(str(self.destination)+"-wal")
        companion.write_bytes(b"fixture companion")
        alias=self.root/"alias.jsonl"
        os.link(companion,alias)
        with self.assertRaisesRegex(SessionError,"cannot ingest itself or a SQLite companion"):
            ingest_session(str(self.destination),str(alias))
        self.assertEqual(self.destination.read_bytes(),before)
        self.assertEqual(companion.read_bytes(),b"fixture companion")
        self.assertEqual(alias.read_bytes(),b"fixture companion")

    def test_stale_private_shm_not_confused_with_uncheckpointed_wal(self):
        temp=self.root/"private"
        temp.mkdir()
        isolated=temp/"scratch.wsdb"
        import_recording(str(self.source),str(isolated))
        shm=Path(str(isolated)+"-shm")
        shm.write_bytes(b"synthetic stale shm")
        sm._verify_closed_import_database(isolated)
        wal=Path(str(isolated)+"-wal")
        wal.write_bytes(b"synthetic transactional data")
        with self.assertRaisesRegex(SessionError,"transactional companion"):
            sm._verify_closed_import_database(isolated)
        self.assertEqual(wal.read_bytes(),b"synthetic transactional data")

    def test_cli_ctrl_c_reports_exit_130_and_no_db(self):
        error = io.StringIO()
        with patch("wirescope.cli.load_config",return_value=({},None,None)), \
                patch("wirescope.cli.MacOSAdapter",autospec=True), \
                patch.object(sm.CorrelationEngine,"observe_generic",side_effect=KeyboardInterrupt("SECRET")), \
                contextlib.redirect_stderr(error):
            with self.assertRaises(SystemExit) as exc:
                cli.main(["session","import",str(self.source),"-o",str(self.destination)])
        self.assertEqual(exc.exception.code,130)
        self.assertIn("Stopped.",error.getvalue())
        self.assertNotIn("SECRET",error.getvalue())
        self.assert_no_publication()
