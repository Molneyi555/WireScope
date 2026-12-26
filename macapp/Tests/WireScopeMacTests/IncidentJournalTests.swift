import Foundation
import SwiftUI
import Testing
@testable import WireScopeMac

@MainActor
private func withJournalFixture(_ body: @MainActor (IncidentJournalStore,UserDefaults,URL) throws -> Void) throws {
    let suite = "WireScope.IncidentJournalTests.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName:suite))
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString,isDirectory:true)
    try FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false)
    defer {
        defaults.removePersistentDomain(forName:suite)
        try? FileManager.default.removeItem(at:dir)
    }
    try body(IncidentJournalStore(defaults:defaults),defaults,dir)
}

@MainActor
@Test("Session notes survive reopened local journal and unavailable evidence; deleting a note does not touch the selected file")
func incidentNotePersistence() throws {
    try withJournalFixture { first,defaults,dir in
        let evidence = dir.appendingPathComponent("invented.wsdb")
        let bytes = Data("invented evidence bytes".utf8)
        try bytes.write(to:evidence)
        let target = try #require(IncidentNoteTarget(url:evidence,sessionIDs:["test-session"]))
        let note = try IncidentRecord.makeSessionNote(title:" Local label ",note:" Observed before change ",target:target)
        #expect(note.title == "Local label" && note.note == "Observed before change")
        #expect(note.isSavedSessionNote && note.referencedSessionIDs == ["test-session"])
        #expect(note.applicationCount == nil && note.remoteConnectionCount == nil && note.warningCount == nil)
        #expect(try first.insert(note) == [note])
        let reopened = IncidentJournalStore(defaults:defaults)
        #expect(try reopened.load() == [note])
        let moved = dir.appendingPathComponent("moved.wsdb")
        try FileManager.default.moveItem(at:evidence,to:moved)
        #expect(try reopened.load() == [note]) // unavailable files do not remove journal entries
        try FileManager.default.moveItem(at:moved,to:evidence)
        #expect(try reopened.remove(id:note.id).isEmpty)
        #expect(try Data(contentsOf:evidence) == bytes)
        #expect(try first.load().isEmpty)
    }
}

@MainActor
@Test("Journal read-modify-write preserves old records and edits made by a second window")
func incidentJournalFreshWrites() throws {
    try withJournalFixture { first,defaults,dir in
        let second = IncidentJournalStore(defaults:defaults)
        let legacy = """
        [{"id":"legacy-capture","title":"Old incident","note":"Legacy note","createdAt":"2026-01-01T10:00:00Z","sessionPath":"/missing/legacy.wsdb","networkStatus":"connected","applicationCount":2,"remoteConnectionCount":1,"warningCount":0,"destinations":[]}]
        """
        defaults.set(Data(legacy.utf8),forKey:IncidentJournalStore.key)
        let old = try #require(first.load().first)
        #expect(!old.isSavedSessionNote && old.applicationCount == 2)
        let target = try #require(IncidentNoteTarget(url:dir.appendingPathComponent("test.wsdb"),sessionIDs:["synthetic"]))
        let one = try IncidentRecord.makeSessionNote(title:"One",note:"",target:target)
        let two = try IncidentRecord.makeSessionNote(title:"Two",note:"",target:target)
        _ = try first.insert(one)
        _ = try second.insert(two)
        #expect(try first.load().map(\.id) == [two.id,one.id,old.id])
        _ = try first.remove(id:one.id)
        #expect(try second.load().map(\.id) == [two.id,old.id])
        _ = try second.remove(id:"absent")
        #expect(try first.load().map(\.id) == [two.id,old.id])
    }
}

@MainActor
@Test("Malformed and full local journal data is never silently overwritten")
func incidentJournalFailClosed() throws {
    try withJournalFixture { journal,defaults,dir in
        let target = try #require(IncidentNoteTarget(url:dir.appendingPathComponent("test.wsdb"),sessionIDs:["synthetic"]))
        let note = try IncidentRecord.makeSessionNote(title:"New note",note:"",target:target)
        let bad = Data("malformed fixture".utf8)
        defaults.set(bad,forKey:IncidentJournalStore.key)
        #expect(throws:IncidentJournalError.unreadable) { try journal.load() }
        #expect(throws:IncidentJournalError.unreadable) { try journal.insert(note) }
        #expect(throws:IncidentJournalError.unreadable) { try journal.remove(id:"previous") }
        #expect(defaults.data(forKey:IncidentJournalStore.key) == bad)
        let entries = try (1...IncidentJournalStore.maximumEntries).map {
            try IncidentRecord.makeSessionNote(title:"Note \($0)",note:"",target:target)
        }
        let full = try JSONEncoder().encode(entries)
        defaults.set(full,forKey:IncidentJournalStore.key)
        #expect(throws:IncidentJournalError.full) { try journal.insert(note) }
        #expect(defaults.data(forKey:IncidentJournalStore.key) == full)
        #expect(try journal.remove(id:entries[0].id).count == IncidentJournalStore.maximumEntries - 1)
        #expect(try journal.insert(note).count == IncidentJournalStore.maximumEntries)
    }
}

@Test("A session note target detects changed path or session IDs; blank and over-limit text are not saved")
func incidentNoteTargetContract() throws {
    let a = URL(fileURLWithPath:"/tmp/selected.wsdb")
    let target = try #require(IncidentNoteTarget(url:a,sessionIDs:["two","one"]))
    #expect(target.matches(url:a,sessionIDs:["one","two"]))
    #expect(!target.matches(url:a,sessionIDs:["two","replacement"]))
    #expect(!target.matches(url:URL(fileURLWithPath:"/tmp/other.wsdb"),sessionIDs:["one","two"]))
    #expect(IncidentNoteTarget(url:URL(fileURLWithPath:"/tmp/not-evidence.har"),sessionIDs:["one"]) == nil)
    #expect(IncidentNoteTarget(url:a,sessionIDs:["one","one"]) == nil)
    #expect(throws:IncidentJournalError.emptyNote) { try IncidentRecord.makeSessionNote(title:" ",note:" ",target:target) }
    #expect(throws:IncidentJournalError.noteTooLong) {
        try IncidentRecord.makeSessionNote(title:"Label",note:String(repeating:"x",count:2_001),target:target)
    }
}

@MainActor
@Test("The local session note editor lays out without constructing a live workspace or submitting")
func incidentNoteEditorOffscreen() throws {
    let target = try #require(IncidentNoteTarget(url:URL(fileURLWithPath:"/tmp/invented.wsdb"),sessionIDs:["synthetic"]))
    var calls = 0
    for language in ["en","ru"] {
        let v = NSHostingView(rootView:IncidentSessionNoteSheet(target:target,save:{ _,_ in calls += 1; return true })
            .environment(\.locale,Locale(identifier:language)).frame(width:520))
        #expect(v.window == nil && v.fittingSize.width == 520 && v.fittingSize.height > 100)
    }
    #expect(calls == 0)
}

@Test("A local session note can only target the matching, verified evidence after loading")
func incidentNoteRequiresMatchingVerifiedEvidence() throws {
    let a = URL(fileURLWithPath:"/tmp/selected.wsdb")
    func target(_ path: String?, _ verified: Bool?, loading: Bool = false) -> IncidentNoteTarget? {
        IncidentNoteTarget.verified(url:a,summaryPath:path,sessionIDs:["synthetic"],
                                    verificationPassed:verified,isLoading:loading)
    }
    #expect(target(a.path,true) == IncidentNoteTarget(url:a,sessionIDs:["synthetic"]))
    #expect(target(a.path,false) == nil)
    #expect(target(a.path,nil) == nil)
    #expect(target(a.path,true,loading:true) == nil)
    #expect(target("/tmp/other.wsdb",true) == nil)
    #expect(target(nil,true) == nil)
    #expect(target("selected.wsdb",true) == nil)
}
