import AppKit
import Foundation
import Observation
import UniformTypeIdentifiers

extension UTType {
    static let wireScopeSession = UTType(exportedAs: "com.molneyi.wirescope.session", conformingTo: .database)
}

@MainActor
@Observable
final class AppStore {
    var section: AppSection = .home
    let live: LiveStore
    var sessionURL: URL?
    var summary: SessionSummary?
    var timeline: [TimelineEvent] = []
    private var linkedEvidenceEvents: [TimelineEvent] = []
    var activityStories: [ActivityStory] = []
    var findings: [Finding] = []
    var verification: VerificationResult?
    var doctor: DoctorResult?
    var selectedEvent: TimelineEvent?
    var selectedFinding: Finding?
    var selectedConnection: LiveConnection?
    var selectedActivity: LiveConnectionGroup?
    var searchText = ""
    var queryText = "events where severity != \"info\" order by timestamp desc limit 100"
    var queryResult = ""
    var activityMessage = "Live monitoring is ready."
    var errorMessage: String?
    var isLoading = false
    let recording: RecordingController
    var recentSessions: [URL] = []
    var incidents: [IncidentRecord] = []
    var networkProfiles: [NetworkProfile] = []
    var watchlist: [WatchlistRule] = []
    var networkCheck: NetworkCheckResult?
    var guardReport: GuardReport?
    var activeFocus: String?
    var comparisonResult = ""
    var comparison: SessionComparisonResult?
    var comparisonBefore: URL?
    var comparisonAfter: URL?
    var askQuestion = ""
    var askResult: AskWireScopeResult?
    var diagnosticResult: DiagnosticResult?
    var isIncidentCapturePresented = false
    var findingRecheck: FindingRecheck?
    var timelineFocusEventID: String?
    var findingReviews: [String: FindingReviewRecord] = [:]

    private let cli = WireScopeCLI()
    private let recentKey = "recentSessionPaths"
    private let incidentJournal = IncidentJournalStore()
    private let profilesKey = "networkProfiles"
    private let watchlistKey = "watchlistRules"
    private let findingReviewsKey = "findingReviewRecords"
    private var watchlistFileVersion: String?
    private var sessionLoadID = UUID()
    private var openedIncidentEvidence: (url: URL, ids: [String])?

    init(live: LiveStore = LiveStore(), recording: RecordingController = RecordingController()) {
        self.live = live
        self.recording = recording
        recentSessions = (UserDefaults.standard.stringArray(forKey: recentKey) ?? [])
            .map(URL.init(fileURLWithPath:))
            .filter { FileManager.default.fileExists(atPath: $0.path) }
        do { incidents = try incidentJournal.load() }
        catch { errorMessage = error.localizedDescription }
        networkProfiles = Self.loadNetworkProfiles()
        findingReviews = Self.loadFindingReviews()
        do {
            let shared = try SharedWatchlistStore.loadShared()
            if shared.exists {
                watchlist = shared.rules
                if let warning = shared.warnings.first { activityMessage = warning }
            } else {
                watchlist = Self.loadLegacyWatchlist()
                if !watchlist.isEmpty { try SharedWatchlistStore.saveShared(watchlist) }
            }
        } catch {
            watchlist = Self.loadLegacyWatchlist()
            errorMessage = error.localizedDescription
        }
        watchlistFileVersion = Self.sharedWatchlistFileVersion()
        comparisonAfter = recentSessions.first
        comparisonBefore = recentSessions.dropFirst().first
    }

    var isRecording: Bool { recording.isRecording }

    var investigationTimeline: [TimelineEvent] {
        let loadedIDs = Set(timeline.map(\.id))
        return timeline + linkedEvidenceEvents.filter { !loadedIDs.contains($0.id) }
    }

    var filteredTimeline: [TimelineEvent] {
        WorkspaceSearch.events(investigationTimeline, focus: activeFocus, matching: searchText)
    }

    var filteredFindings: [Finding] {
        let scoped = activeFocus.map { focus in
            findings.filter {
                $0.title.localizedCaseInsensitiveContains(focus)
                    || $0.ruleID.localizedCaseInsensitiveContains(focus)
                    || $0.category.localizedCaseInsensitiveContains(focus)
            }
        } ?? findings
        guard !searchText.isEmpty else { return scoped }
        return scoped.filter {
            $0.title.localizedCaseInsensitiveContains(searchText)
                || $0.ruleID.localizedCaseInsensitiveContains(searchText)
                || $0.category.localizedCaseInsensitiveContains(searchText)
        }
    }

    var unresolvedFindingCount: Int {
        findings.filter { findingReview(for: $0).status != .resolved }.count
    }

    var filteredConnections: [LiveConnection] {
        let connections = live.latest?.connections ?? []
        let scoped = activeFocus.map { focus in
            connections.filter { connection in
                connection.process.localizedCaseInsensitiveContains(focus)
                    || (connection.remote?.host.localizedCaseInsensitiveContains(focus) ?? false)
                    || connection.path.localizedCaseInsensitiveContains(focus)
            }
        } ?? connections
        guard !searchText.isEmpty else { return scoped }
        return scoped.filter {
            $0.process.localizedCaseInsensitiveContains(searchText)
                || ($0.remote?.host.localizedCaseInsensitiveContains(searchText) ?? false)
                || $0.path.localizedCaseInsensitiveContains(searchText)
        }
    }

    var filteredActivityGroups: [LiveConnectionGroup] {
        let groups = live.latest?.connectionGroups ?? []
        let focused = activeFocus.map { focus in
            groups.filter {
                $0.application.localizedCaseInsensitiveContains(focus)
                    || $0.destination.localizedCaseInsensitiveContains(focus)
                    || $0.classification.localizedCaseInsensitiveContains(focus)
            }
        } ?? groups
        guard !searchText.isEmpty else { return focused }
        return focused.filter {
            $0.application.localizedCaseInsensitiveContains(searchText)
                || $0.destination.localizedCaseInsensitiveContains(searchText)
                || $0.classification.localizedCaseInsensitiveContains(searchText)
        }
    }

    // Read observed inputs here even on a cache hit so SwiftUI still observes
    // snapshot, pause/resume and rule changes. Derived storage is not observable.
    private var watchlistEvaluation: WatchlistEvaluation {
        live.evaluateWatchlist(watchlist)
    }

    var watchlistMatches: [WatchlistMatch] { watchlistEvaluation.matches }

    var enabledWatchRuleCount: Int { watchlist.filter(\.enabled).count }
    var pausedWatchRuleCount: Int { watchlist.count - enabledWatchRuleCount }
    var watchCommand: String { WatchlistCLI.command(for: watchlist) }
    var savedWatchCommand: String { WatchlistCLI.savedCommand() }
    var sharedWatchlistPath: String { SharedWatchlistStore.sharedURL.path }

    func matchingWatchRules(for activity: LiveConnectionGroup) -> [WatchlistRule] {
        watchlistEvaluation.matching(activity)
    }

    func isWatched(_ activity: LiveConnectionGroup) -> Bool {
        !matchingWatchRules(for: activity).isEmpty
    }

    func matchCount(for rule: WatchlistRule) -> Int {
        guard rule.enabled else { return 0 }
        return watchlistEvaluation.matchCount(rule)
    }

    @discardableResult
    func addWatchTerm(_ value: String) -> Bool {
        let term = WatchlistRule.normalized(value)
        guard !term.isEmpty else { return false }
        var duplicate = false
        var added = false
        guard mutateSharedWatchlist({ rules in
            guard !rules.contains(where: { WatchlistRule.canonical($0.term) == WatchlistRule.canonical(term) }) else {
                duplicate = true
                return rules
            }
            guard rules.count < SharedWatchlistStore.maximumRules else {
                throw SharedWatchlistError.invalid("the local watchlist is limited to 32 terms")
            }
            var updated = rules
            updated.insert(WatchlistRule(term: term), at: 0)
            added = true
            return updated
        }) else { return false }
        guard !duplicate else {
            activityMessage = "\(AppLocalization.string("Already watching")) \(term)."
            return false
        }
        guard added else { return false }
        activityMessage = "\(AppLocalization.string("Now watching")) \(term)."
        return true
    }

    func removeWatchRule(_ rule: WatchlistRule) {
        guard mutateSharedWatchlist({ rules in rules.filter { $0.id != rule.id } }) else { return }
        activityMessage = "\(rule.term) — \(AppLocalization.string("removed from the watchlist"))."
    }

    func setWatchRule(_ rule: WatchlistRule, enabled: Bool) {
        guard mutateSharedWatchlist({ rules in
            rules.map { $0.id == rule.id ? $0.settingEnabled(enabled) : $0 }
        }) else { return }
        activityMessage = enabled
            ? "\(rule.term) — \(AppLocalization.string("watch resumed"))."
            : "\(rule.term) — \(AppLocalization.string("watch paused"))."
    }

    func setAllWatchRules(enabled: Bool) {
        guard mutateSharedWatchlist({ rules in rules.map { $0.settingEnabled(enabled) } }) else { return }
        activityMessage = enabled
            ? AppLocalization.string("All Watchlist rules resumed.")
            : AppLocalization.string("All Watchlist rules paused.")
    }

    func clearWatchlist() {
        guard mutateSharedWatchlist({ _ in [] }) else { return }
        activityMessage = AppLocalization.string("Watchlist cleared.")
    }

    func addActivityToWatchlist(_ activity: LiveConnectionGroup, application: Bool = false) {
        _ = addWatchTerm(application ? activity.application : activity.destination)
    }

    func copyWatchCommand() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(watchCommand, forType: .string)
        activityMessage = AppLocalization.string("Passive watch command copied.")
    }

    func copySavedWatchCommand() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(savedWatchCommand, forType: .string)
        activityMessage = AppLocalization.string("Shared Watchlist command copied.")
    }

    func reloadSharedWatchlist() {
        do {
            let result = try SharedWatchlistStore.loadShared()
            watchlist = result.rules
            persistLegacyWatchlist()
            watchlistFileVersion = Self.sharedWatchlistFileVersion()
            activityMessage = result.warnings.first ?? AppLocalization.string("Shared Watchlist reloaded.")
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func refreshSharedWatchlistIfChanged() {
        let currentVersion = Self.sharedWatchlistFileVersion()
        guard currentVersion != watchlistFileVersion else { return }
        do {
            let result = try SharedWatchlistStore.loadShared()
            watchlist = result.rules
            persistLegacyWatchlist()
            watchlistFileVersion = currentVersion
            activityMessage = result.warnings.first
                ?? AppLocalization.string("Watchlist changes from Terminal were applied.")
        } catch {
            watchlistFileVersion = currentVersion
            errorMessage = error.localizedDescription
        }
    }

    func revealSharedWatchlist() {
        do {
            if !FileManager.default.fileExists(atPath: SharedWatchlistStore.sharedURL.path) {
                try SharedWatchlistStore.saveShared(watchlist)
            }
            NSWorkspace.shared.activateFileViewerSelecting([SharedWatchlistStore.sharedURL])
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func chooseWatchlistImport() {
        let panel = NSOpenPanel()
        panel.title = AppLocalization.string("Import Watchlist")
        panel.message = AppLocalization.string("Choose a WireScope Watchlist JSON file. Existing rules can be merged or replaced.")
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let incoming = try SharedWatchlistStore.load(from: url)
            let choice = NSAlert()
            choice.messageText = AppLocalization.string("Import Watchlist")
            choice.informativeText = AppLocalization.string("Merge with current rules or replace them?")
            choice.addButton(withTitle: AppLocalization.string("Merge"))
            choice.addButton(withTitle: AppLocalization.string("Replace"))
            choice.addButton(withTitle: AppLocalization.string("Cancel"))
            switch choice.runModal() {
            case .alertFirstButtonReturn:
                guard mutateSharedWatchlist({ current in
                    var seen = Set(current.map { WatchlistRule.canonical($0.term) })
                    var merged = current
                    for rule in incoming.rules where merged.count < SharedWatchlistStore.maximumRules {
                        if seen.insert(WatchlistRule.canonical(rule.term)).inserted { merged.append(rule) }
                    }
                    return merged
                }) else { return }
            case .alertSecondButtonReturn:
                guard mutateSharedWatchlist({ _ in
                    Array(incoming.rules.prefix(SharedWatchlistStore.maximumRules))
                }) else { return }
            default:
                return
            }
            activityMessage = incoming.warnings.first ?? AppLocalization.string("Watchlist imported.")
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func exportWatchlist() {
        let panel = NSSavePanel()
        panel.title = AppLocalization.string("Export Watchlist")
        panel.nameFieldStringValue = "WireScope-Watchlist.json"
        panel.allowedContentTypes = [.json]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try SharedWatchlistStore.save(watchlist, to: url)
            activityMessage = AppLocalization.string("Private Watchlist exported.")
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func focus(on value: String) {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        activeFocus = trimmed
        searchText = ""
    }

    func clearFocus() { activeFocus = nil }

    func showCause(for finding: Finding) async {
        guard !isLoading else { return }
        var targetEvent = FindingEvidenceSelection.event(for: finding, in: investigationTimeline)
        if targetEvent == nil, let target = sessionURL {
            let loadID = sessionLoadID
            isLoading = true
            defer { if sessionLoadID == loadID { isLoading = false } }
            do {
                let explanation = try await cli.decode(
                    FindingExplanation.self,
                    arguments: ["session", "why", target.path, finding.id, "--json"]
                )
                guard sessionLoadID == loadID, sessionURL == target else { return }
                linkedEvidenceEvents = Array(explanation.events.prefix(100))
                targetEvent = FindingEvidenceSelection.event(for: finding, in: linkedEvidenceEvents)
                    ?? linkedEvidenceEvents.first
            } catch {
                guard sessionLoadID == loadID else { return }
                errorMessage = error.localizedDescription
                return
            }
        }
        guard let event = targetEvent else {
            errorMessage = AppLocalization.string("The linked event is outside the loaded timeline or this finding has no event reference. Inspect its evidence references for details.")
            return
        }
        selectedEvent = event
        timelineFocusEventID = event.id
        activeFocus = nil
        searchText = ""
        section = .timeline
        activityMessage = AppLocalization.string("Showing the event referenced by this finding.")
    }

    func recheckFinding(_ finding: Finding) async {
        guard !isLoading else { return }
        let key = findingReviewID(for: finding)
        let requestID = UUID()
        var previous: NetworkCheckResult?
        if let check = findingRecheck, check.findingKey == key,
           case .completed(let result, _) = check.phase { previous = result }
        findingRecheck = FindingRecheck(findingKey: key, requestID: requestID, startedAt: Date(), phase: .checking)
        isLoading = true
        errorMessage = nil
        defer {
            if findingRecheck?.requestID == requestID { isLoading = false }
        }
        do {
            let result = try await cli.decode(
                NetworkCheckResult.self, arguments: ["check", "--json"], accepting: [0, 1]
            )
            guard findingRecheck?.requestID == requestID, findingReviewID(for: finding) == key else { return }
            findingRecheck?.phase = .completed(result, previous: previous)
        } catch {
            guard findingRecheck?.requestID == requestID, findingReviewID(for: finding) == key else { return }
            findingRecheck?.phase = .failed(error.localizedDescription)
        }
    }

    func recheck(for finding: Finding) -> FindingRecheck? {
        guard findingRecheck?.findingKey == findingReviewID(for: finding) else { return nil }
        return findingRecheck
    }

    func findingReview(for finding: Finding) -> FindingReviewRecord {
        let id = findingReviewID(for: finding)
        return findingReviews[id] ?? .empty(id: id)
    }

    func setFindingStatus(_ status: FindingReviewStatus, for finding: Finding) {
        let id = findingReviewID(for: finding)
        var review = findingReviews[id] ?? .empty(id: id)
        review.status = status
        review.updatedAt = Date()
        findingReviews[id] = review
        persistFindingReviews()
        activityMessage = "\(AppLocalization.engineText(finding.title)) — \(status.title)."
    }

    func saveFindingNote(_ note: String, for finding: Finding) {
        let id = findingReviewID(for: finding)
        var review = findingReviews[id] ?? .empty(id: id)
        review.note = String(note.trimmingCharacters(in: .whitespacesAndNewlines).prefix(2_000))
        review.updatedAt = Date()
        findingReviews[id] = review
        persistFindingReviews()
        activityMessage = AppLocalization.string("Finding note saved locally.")
    }

    func copyFindingActionSummary(_ finding: Finding) {
        let review = findingReview(for: finding)
        var lines = [
            "WireScope · \(AppLocalization.engineText(finding.title))",
            "\(AppLocalization.string("Status")): \(review.status.title)",
            AppLocalization.engineText(finding.explanation)
        ]
        if !finding.recommendation.isEmpty {
            lines.append("\(AppLocalization.string("Next safe steps")): \(AppLocalization.engineText(finding.recommendation))")
        }
        if !review.note.isEmpty {
            lines.append("\(AppLocalization.string("Local note")): \(review.note)")
        }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
        activityMessage = AppLocalization.string("Finding action summary copied.")
    }

    func requestIncidentCapture() {
        guard live.latest != nil else {
            errorMessage = AppLocalization.string("Start passive monitoring before capturing an incident.")
            return
        }
        section = .incidents
        isIncidentCapturePresented = true
    }

    func askWireScope(_ question: String? = nil) {
        let value = (question ?? askQuestion).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !value.isEmpty else { return }
        askQuestion = value
        askResult = AskWireScope.interpret(value)
        diagnosticResult = nil
        if let scenario = askResult?.scenario {
            Task { await runGuidedDiagnostic(scenario: scenario, active: false) }
        }
    }

    func runGuidedDiagnostic(scenario: String, active: Bool) async {
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            diagnosticResult = try await cli.decode(
                DiagnosticResult.self,
                arguments: ["diagnose", "--scenario", scenario] + (active ? ["--active"] : []) + ["--json"],
                accepting: [0, 1]
            )
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func performAskAction() {
        guard let result = askResult else { return }
        if let focus = result.focus { self.focus(on: focus) }
        section = diagnosticResult?.requiredProbe != nil ? .health : result.destination
    }

    func chooseSession() {
        let panel = NSOpenPanel()
        panel.title = "Open WireScope Session"
        panel.message = "Choose a local .wsdb investigation. It remains on this Mac."
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.allowedContentTypes = [.wireScopeSession]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        Task { await openSession(url) }
    }

    func chooseEvidenceToImport() {
        let panel = NSOpenPanel()
        panel.title = AppLocalization.string("Import Evidence…")
        panel.message = EvidenceFileImport.pickerMessage
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK else { return }
        importEvidence(panel.urls)
    }

    @discardableResult
    func handleDroppedFiles(_ urls: [URL]) -> Bool {
        let files = urls.filter(\.isFileURL)
        guard !files.isEmpty else { return false }
        if files.count == 1, let file = files.first, file.pathExtension.lowercased() == "wsdb" {
            Task { await openSession(file) }
        } else {
            importEvidence(files)
        }
        return true
    }

    func revealSession(_ url: URL) {
        NSWorkspace.shared.activateFileViewerSelecting([url])
    }

    func removeRecentSession(_ url: URL) {
        recentSessions.removeAll { $0.standardizedFileURL == url.standardizedFileURL }
        persistRecentSessions()
        synchronizeComparisonSelection()
    }

    func clearRecentSessions() {
        recentSessions = []
        persistRecentSessions()
        synchronizeComparisonSelection()
    }

    func refreshIncidentJournal() {
        do { incidents = try incidentJournal.load() }
        catch { errorMessage = error.localizedDescription }
    }

    var incidentNoteTarget: IncidentNoteTarget? {
        IncidentNoteTarget.verified(url: sessionURL, summaryPath: summary?.path,
                                    sessionIDs: summary?.sessions.map(\.id) ?? [],
                                    verificationPassed: verification?.passed, isLoading: isLoading)
    }

    @discardableResult
    func addSessionIncident(title: String, note: String, target: IncidentNoteTarget) -> Bool {
        do {
            guard incidentNoteTarget == target else { throw IncidentJournalError.staleSelection }
            let record = try IncidentRecord.makeSessionNote(title:title,note:note,target:target)
            incidents = try incidentJournal.insert(record)
            activityMessage = AppLocalization.string("Session note added to the local journal.")
            return true
        } catch { errorMessage = error.localizedDescription; return false }
    }

    func captureIncident(title: String, note: String) {
        guard title.trimmingCharacters(in:.whitespacesAndNewlines).count <= 120,
              note.trimmingCharacters(in:.whitespacesAndNewlines).count <= 2_000 else {
            errorMessage = IncidentJournalError.noteTooLong.localizedDescription
            return
        }
        do { try incidentJournal.checkRoom() }
        catch { errorMessage = error.localizedDescription; return }
        let panel = NSSavePanel()
        panel.title = AppLocalization.string("Capture Incident")
        panel.nameFieldStringValue = "WireScope-Incident-\(Self.fileTimestamp()).wsdb"
        panel.allowedContentTypes = [.wireScopeSession]
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        Task {
            isLoading = true
            errorMessage = nil
            defer { isLoading = false }
            do {
                let capturedSnapshot = try await writeLiveSession(
                    to: destination,
                    title: title.trimmingCharacters(in: .whitespacesAndNewlines)
                )
                let record = IncidentRecord.make(
                    title: title,
                    note: note,
                    destination: destination,
                    snapshot: capturedSnapshot
                )
                // Evidence was already saved. If the journal changed while
                // writing, report the local note failure without deleting it.
                remember(destination)
                do { incidents = try incidentJournal.insert(record) }
                catch {
                    errorMessage = error.localizedDescription
                    activityMessage = AppLocalization.string("Session saved; journal entry was not added.")
                    return
                }
                await openSession(destination)
                section = .incidents
                activityMessage = AppLocalization.string("Incident captured, verified and added to the local journal.")
            } catch {
                errorMessage = error.localizedDescription
                activityMessage = AppLocalization.string("Incident capture failed.")
            }
        }
    }

    func deleteIncident(_ incident: IncidentRecord) {
        do {
            incidents = try incidentJournal.remove(id:incident.id)
            activityMessage = AppLocalization.string("Incident removed from the journal. The session file was kept.")
        } catch { errorMessage = error.localizedDescription }
    }

    func revealIncident(_ incident: IncidentRecord) {
        NSWorkspace.shared.activateFileViewerSelecting([incident.sessionURL])
    }

    func openIncident(_ incident: IncidentRecord) {
        Task { await openSession(incident.sessionURL, expectedSessionIDs:incident.referencedSessionIDs) }
    }

    func saveNetworkProfile(name: String) {
        guard let snapshot = live.latest else {
            errorMessage = AppLocalization.string("Start passive monitoring before saving a network profile.")
            return
        }
        let profile = NetworkProfile.make(name: name, snapshot: snapshot)
        networkProfiles.removeAll { $0.name.caseInsensitiveCompare(profile.name) == .orderedSame }
        networkProfiles.insert(profile, at: 0)
        networkProfiles = Array(networkProfiles.prefix(12))
        persistNetworkProfiles()
        activityMessage = AppLocalization.string("Network profile saved locally.")
    }

    func deleteNetworkProfile(_ profile: NetworkProfile) {
        networkProfiles.removeAll { $0.id == profile.id }
        persistNetworkProfiles()
        activityMessage = AppLocalization.string("Network profile removed.")
    }

    func compareNetworkProfile(_ profile: NetworkProfile) -> NetworkProfileComparison {
        NetworkProfileComparison.make(profile: profile, snapshot: live.latest)
    }

    func importEvidence(_ urls: [URL]) {
        Task {
            isLoading = true
            errorMessage = nil
            defer { isLoading = false }
            var lastImported: URL?
            var importedCount = 0
            var failures: [String] = []
            for source in urls {
                if source.pathExtension.lowercased() == "wsdb" {
                    lastImported = source
                    continue
                }
                do {
                    let destination = try await EvidenceFileImport.run(source) { [cli] arguments in
                        try await cli.run(arguments)
                    }
                    lastImported = destination
                    importedCount += 1
                } catch {
                    failures.append("\(source.lastPathComponent): \(error.localizedDescription)")
                }
            }
            if let lastImported {
                await openSession(lastImported)
            } else {
                section = .sessions
            }
            if importedCount > 0 {
                activityMessage = "Imported and verified \(importedCount) \(importedCount == 1 ? "file" : "files")."
            }
            if !failures.isEmpty {
                errorMessage = (["Some files could not be imported:"] + failures).joined(separator: "\n")
            }
        }
    }

    func openSession(_ url: URL, expectedSessionIDs: [String]? = nil) async {
        openedIncidentEvidence = expectedSessionIDs.map { (url.standardizedFileURL, $0.sorted()) }
        sessionURL = url
        section = .sessions
        clearSessionEvidence()
        if await reload() {
            remember(url)
        }
    }

    func startLive() { live.start() }

    func stopLive() { live.stop() }

    func runInternetCheck(active: Bool, navigate: Bool = true) async {
        guard !isLoading else { return }
        isLoading = true
        errorMessage = nil
        networkCheck = nil
        defer { isLoading = false }
        do {
            networkCheck = try await cli.decode(
                NetworkCheckResult.self,
                arguments: ["check"] + (active ? ["--active"] : []) + ["--json"],
                accepting: [0, 1]
            )
            if navigate { section = .health }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func runProtectionSnapshot() async {
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            guardReport = try await cli.decode(
                GuardReport.self,
                arguments: ["guard", "--duration", "0", "--json"]
            )
            section = .health
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func runSlowInternetDiagnosis(active: Bool) async {
        isLoading = true
        errorMessage = nil
        diagnosticResult = nil
        defer { isLoading = false }
        do {
            diagnosticResult = try await cli.decode(
                DiagnosticResult.self,
                arguments: ["diagnose", "--scenario", "slow-internet"] + (active ? ["--active"] : []) + ["--json"],
                accepting: [0, 1]
            )
            section = .health
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func saveRecentLive() {
        guard !live.snapshots.isEmpty else {
            errorMessage = AppLocalization.string("No live observations are available yet.")
            return
        }
        let panel = NSSavePanel()
        panel.title = "Save Recent Live Observations"
        panel.nameFieldStringValue = "WireScope-Live-\(Self.fileTimestamp()).wsdb"
        panel.allowedContentTypes = [.wireScopeSession]
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        Task {
            do {
                _ = try await writeLiveSession(
                    to: destination,
                    title: destination.deletingPathExtension().lastPathComponent
                )
                remember(destination)
                activityMessage = "Saved and verified the recent live observations."
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    @discardableResult
    func reload() async -> Bool {
        guard let targetURL = sessionURL else { return false }
        let expectedSessionIDs = openedIncidentEvidence.flatMap { $0.url == targetURL.standardizedFileURL ? $0.ids : nil }
        verification = nil
        let loadID = UUID()
        sessionLoadID = loadID
        isLoading = true
        errorMessage = nil
        activityMessage = "Reading local evidence…"
        defer {
            if sessionLoadID == loadID {
                isLoading = false
            }
        }
        do {
            async let summaryValue = cli.decode(
                SessionSummary.self,
                arguments: ["session", "show", targetURL.path, "--json"]
            )
            async let timelineValue = cli.decode(
                [TimelineEvent].self,
                arguments: ["session", "timeline", targetURL.path, "--limit", "2000", "--reverse", "--json"]
            )
            async let storiesValue = cli.decode(
                [ActivityStory].self,
                arguments: ["session", "timeline", targetURL.path, "--limit", "2000", "--reverse", "--stories", "--json"]
            )
            async let findingsValue = cli.decode(
                FindingEnvelope.self,
                arguments: ["session", "findings", targetURL.path, "--format", "json"]
            )
            let (newSummary, newTimeline, newStories, findingEnvelope) = try await (
                summaryValue, timelineValue, storiesValue, findingsValue
            )
            guard sessionLoadID == loadID, sessionURL?.standardizedFileURL == targetURL.standardizedFileURL else {
                return false
            }
            if let expectedSessionIDs,
               newSummary.sessions.map(\.id).sorted() != expectedSessionIDs {
                sessionURL = nil
                clearSessionEvidence()
                throw IncidentJournalError.evidenceChanged
            }
            summary = newSummary
            timeline = newTimeline
            activityStories = newStories.sorted {
                if $0.startedAt == $1.startedAt { return $0.id > $1.id }
                return $0.startedAt > $1.startedAt
            }
            findings = findingEnvelope.findings
            selectedEvent = newTimeline.first
            selectedFinding = findingEnvelope.findings.first
            activityMessage = "Loaded \(newSummary.counts.events.formatted()) events from \(targetURL.lastPathComponent)."
            await loadHealth(for: targetURL, loadID: loadID)
            return sessionLoadID == loadID
        } catch {
            guard sessionLoadID == loadID else { return false }
            errorMessage = error.localizedDescription
            activityMessage = "Could not load the selected session."
            return false
        }
    }

    private func loadHealth(for sessionURL: URL, loadID: UUID) async {
        async let verificationValue = cli.decode(
            VerificationResult.self,
            arguments: ["session", "verify", sessionURL.path, "--json"],
            accepting: [0, 1]
        )
        async let doctorValue = cli.decode(
            DoctorResult.self,
            arguments: ["session", "doctor", sessionURL.path, "--json"],
            accepting: [0, 1]
        )
        do {
            let (newVerification, newDoctor) = try await (verificationValue, doctorValue)
            guard sessionLoadID == loadID, self.sessionURL?.standardizedFileURL == sessionURL.standardizedFileURL else {
                return
            }
            verification = newVerification
            doctor = newDoctor
        } catch {
            guard sessionLoadID == loadID else { return }
            errorMessage = error.localizedDescription
        }
    }

    private func clearSessionEvidence() {
        findingRecheck = nil
        timelineFocusEventID = nil
        linkedEvidenceEvents = []
        summary = nil
        timeline = []
        activityStories = []
        findings = []
        verification = nil
        doctor = nil
        comparison = nil
        comparisonResult = ""
        selectedEvent = nil
        selectedFinding = nil
        queryResult = ""
    }

    func runQuery() async {
        guard let sessionURL, !queryText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        isLoading = true
        errorMessage = nil
        defer { isLoading = false }
        do {
            queryResult = try await cli.prettyJSON(
                arguments: ["session", "query", sessionURL.path, queryText, "--json"]
            )
            activityMessage = "Bounded query completed locally."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func runComparison() async {
        guard let before = comparisonBefore, let after = comparisonAfter, before != after else { return }
        isLoading = true
        errorMessage = nil
        comparison = nil
        comparisonResult = ""
        defer { isLoading = false }
        do {
            let result = try await cli.decodeAndPretty(
                SessionComparisonResult.self,
                arguments: ["compare", before.path, after.path, "--json"]
            )
            comparison = result.value
            comparisonResult = result.pretty
            activityMessage = "Semantic session comparison completed locally."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func analyzeSession() async {
        await runEngineAction(
            message: "Running reviewed core analysis…",
            success: "Core analysis completed.",
            arguments: ["session", "analyze", sessionURL?.path ?? "", "--builtin-pack", "core", "--json"]
        )
    }

    func correlateSession() async {
        await runEngineAction(
            message: "Rebuilding cross-sensor relations…",
            success: "Correlation rebuilt deterministically.",
            arguments: ["session", "correlate", sessionURL?.path ?? "", "--json"]
        )
    }

    func verifySession() async {
        guard let sessionURL else { return }
        isLoading = true
        errorMessage = nil
        activityMessage = "Verifying session integrity…"
        let loadID = sessionLoadID
        verification = nil
        defer { if sessionLoadID == loadID { isLoading = false } }
        do {
            let result = try await cli.decode(
                VerificationResult.self,
                arguments: ["session", "verify", sessionURL.path, "--json"],
                accepting: [0, 1]
            )
            guard loadID == sessionLoadID, self.sessionURL?.standardizedFileURL == sessionURL.standardizedFileURL else { return }
            verification = result
            activityMessage = result.passed
                ? "Session integrity verified."
                : "Verification found issues that need attention."
        } catch {
            guard loadID == sessionLoadID, self.sessionURL?.standardizedFileURL == sessionURL.standardizedFileURL else { return }
            errorMessage = error.localizedDescription
            activityMessage = "Verification failed."
        }
    }

    func startRecording() {
        let panel = NSSavePanel()
        panel.title = "Record WireScope Session"
        panel.nameFieldStringValue = "WireScope-\(Self.fileTimestamp()).wsdb"
        panel.allowedContentTypes = [.wireScopeSession]
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        let configuredDuration = UserDefaults.standard.integer(forKey: "recordingDuration")
        let duration = configuredDuration == 0 ? 30 : max(5, configuredDuration)
        activityMessage = "Recording network evidence…"
        do {
            try recording.start(
                destination: destination,
                duration: duration,
                title: destination.deletingPathExtension().lastPathComponent
            ) { [weak self] destination, completedNormally in
                guard let self else { return }
                Task { await self.finishRecording(destination, completedNormally: completedNormally) }
            }
        } catch {
            errorMessage = error.localizedDescription
            activityMessage = "Recording failed."
        }
    }

    func stopRecording() {
        recording.stop()
        activityMessage = "Stopping recording and preserving the recovery checkpoint…"
    }

    private func finishRecording(_ destination: URL, completedNormally: Bool) async {
        do {
            async let verificationValue = cli.decode(
                VerificationResult.self,
                arguments: ["session", "verify", destination.path, "--json"],
                accepting: [0, 1]
            )
            async let summaryValue = cli.decode(
                SessionSummary.self,
                arguments: ["session", "show", destination.path, "--json"]
            )
            let (result, recordedSummary) = try await (verificationValue, summaryValue)
            let sessionCompleted = recordedSummary.sessions.last?.status == "complete"
            let complete = result.passed && sessionCompleted && completedNormally
            recording.markVerified(complete)
            remember(destination)
            if complete {
                await openSession(destination)
                activityMessage = "Recording completed and verified."
            } else {
                sessionURL = destination
                section = .sessions
                activityMessage = "The recording is interrupted. Use session recovery before analysis."
            }
        } catch {
            recording.markFailed(error.localizedDescription)
            errorMessage = error.localizedDescription
            activityMessage = "Recording stopped, but verification could not complete."
        }
    }

    func exportSession(_ action: SessionExportAction) {
        guard let sessionURL else {
            errorMessage = AppLocalization.string("Open or record a session before exporting evidence.")
            return
        }
        let panel = NSSavePanel()
        panel.title = action.title
        panel.message = action.isShareSafe
            ? AppLocalization.string("This derivative is sanitized for sharing, but you should still review it before publishing.")
            : AppLocalization.string("This derivative may contain private local evidence and is not prepared for sharing.")
        panel.nameFieldStringValue = action.defaultFilename(for: sessionURL)
        panel.allowedContentTypes = [action.contentType]
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        Task {
            isLoading = true
            errorMessage = nil
            activityMessage = AppLocalization.string("Creating local derivative…")
            defer { isLoading = false }
            do {
                _ = try await cli.run(action.arguments(sessionPath: sessionURL.path, outputPath: destination.path))
                activityMessage = action.isShareSafe
                    ? AppLocalization.string("Share-safe derivative created. Review it before publishing.")
                    : AppLocalization.string("Private local derivative created.")
                if action.opensAfterExport {
                    NSWorkspace.shared.open(destination)
                } else {
                    NSWorkspace.shared.activateFileViewerSelecting([destination])
                }
            } catch {
                errorMessage = error.localizedDescription
                activityMessage = AppLocalization.string("Export failed.")
            }
        }
    }

    func generateReport() { exportSession(.privateReport) }

    func generateShareSafeReport() { exportSession(.shareSafeReport) }

    func exportShareSafeJSON() { exportSession(.shareSafeJSON) }

    func exportShareSafeJSONL() { exportSession(.shareSafeJSONL) }

    func exportShareSafeBundle() { exportSession(.shareSafeBundle) }

    func exportPrivateBundle() { exportSession(.privateBundle) }

    func exportSARIF() { exportSession(.sarif) }

    var sessionSummaryText: String? {
        guard let summary else { return nil }
        return SessionClipboardSummary.make(summary: summary, sessionURL: sessionURL, verification: verification)
    }

    func copySessionSummary() {
        guard let value = sessionSummaryText else {
            errorMessage = AppLocalization.string("Open or record a session before copying its summary.")
            return
        }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(value, forType: .string)
        activityMessage = AppLocalization.string("Investigation summary copied without the local folder path.")
    }

    func compactSession() {
        guard let sessionURL else { return }
        let panel = NSSavePanel()
        panel.title = "Create Compact Verified Copy"
        panel.nameFieldStringValue = sessionURL.deletingPathExtension().lastPathComponent + "-compact.wsdb"
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        Task {
            do {
                _ = try await cli.run([
                    "session", "compact", sessionURL.path, "--output", destination.path, "--json"
                ])
                activityMessage = "Verified compact copy created. The source was unchanged."
                remember(destination)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    func recoverSession() {
        guard let sessionURL else { return }
        let panel = NSSavePanel()
        panel.title = "Recover Interrupted Recording"
        panel.nameFieldStringValue = sessionURL.deletingPathExtension().lastPathComponent + "-recovered.wsdb"
        panel.allowedContentTypes = [.wireScopeSession]
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        Task {
            isLoading = true
            errorMessage = nil
            defer { isLoading = false }
            do {
                _ = try await cli.run([
                    "session", "recover", sessionURL.path,
                    "--output", destination.path, "--json"
                ])
                _ = try await cli.run(["session", "verify", destination.path, "--json"])
                remember(destination)
                await openSession(destination)
                activityMessage = "Recovered and verified copy created. The source was unchanged."
            } catch {
                errorMessage = error.localizedDescription
                activityMessage = "Session recovery failed."
            }
        }
    }

    private func writeLiveSession(to destination: URL, title: String) async throws -> LiveSnapshot? {
        let manager = FileManager.default
        let capturedSnapshot = live.latest
        let events = try live.eventEnvelopesForSaving()
        guard !events.isEmpty else {
            throw WireScopeCLIError.invalidOutput(AppLocalization.string("No live observations are available yet."))
        }

        let temporary = manager.temporaryDirectory
            .appendingPathComponent("wirescope-live-\(UUID().uuidString).jsonl")
        let staging = destination.deletingLastPathComponent()
            .appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).staging.wsdb")
        defer {
            try? manager.removeItem(at: temporary)
            try? manager.removeItem(at: staging)
        }
        let contents = events.reduce(into: Data()) { value, event in
            value.append(event)
            value.append(0x0A)
        }
        try contents.write(to: temporary, options: [.atomic])
        try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: temporary.path)
        var importArguments = [
            "session", "import", temporary.path, "--format", "jsonl",
            "--output", staging.path
        ]
        let cleanedTitle = title.trimmingCharacters(in: .whitespacesAndNewlines)
        if !cleanedTitle.isEmpty { importArguments += ["--title", cleanedTitle] }
        _ = try await cli.run(importArguments)
        _ = try await cli.run(["session", "verify", staging.path, "--json"], accepting: [0])
        try publishVerifiedSession(staging, to: destination)
        return capturedSnapshot
    }

    private func publishVerifiedSession(_ staging: URL, to destination: URL) throws {
        let manager = FileManager.default
        if manager.fileExists(atPath: destination.path) {
            _ = try manager.replaceItemAt(destination, withItemAt: staging)
        } else {
            try manager.moveItem(at: staging, to: destination)
        }
        try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
    }

    private func remember(_ url: URL) {
        recentSessions.removeAll { $0.standardizedFileURL == url.standardizedFileURL }
        recentSessions.insert(url, at: 0)
        recentSessions = Array(recentSessions.prefix(8))
        persistRecentSessions()
        synchronizeComparisonSelection()
    }

    private func persistRecentSessions() {
        UserDefaults.standard.set(recentSessions.map(\.path), forKey: recentKey)
    }

    private func persistNetworkProfiles() {
        guard let data = try? JSONEncoder().encode(networkProfiles) else { return }
        UserDefaults.standard.set(data, forKey: profilesKey)
    }

    @discardableResult
    private func mutateSharedWatchlist(
        _ mutation: ([WatchlistRule]) throws -> [WatchlistRule]
    ) -> Bool {
        do {
            let result = try SharedWatchlistStore.mutateShared(mutation)
            watchlist = result.rules
            persistLegacyWatchlist()
            watchlistFileVersion = Self.sharedWatchlistFileVersion()
            if let warning = result.warnings.first { activityMessage = warning }
            return true
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
    }

    private func persistLegacyWatchlist() {
        guard let data = try? JSONEncoder().encode(watchlist) else { return }
        UserDefaults.standard.set(data, forKey: watchlistKey)
    }

    private static func loadNetworkProfiles() -> [NetworkProfile] {
        guard let data = UserDefaults.standard.data(forKey: "networkProfiles"),
              let values = try? JSONDecoder().decode([NetworkProfile].self, from: data) else { return [] }
        return Array(values.prefix(12))
    }

    private func findingReviewID(for finding: Finding) -> String {
        let scope = summary?.sessions.last?.id ?? sessionURL?.lastPathComponent ?? "live"
        return "\(scope)|\(finding.id)"
    }

    private func persistFindingReviews() {
        let bounded = findingReviews.values
            .sorted { $0.updatedAt > $1.updatedAt }
            .prefix(500)
        guard let data = try? JSONEncoder().encode(Array(bounded)) else { return }
        UserDefaults.standard.set(data, forKey: findingReviewsKey)
    }

    private static func loadFindingReviews() -> [String: FindingReviewRecord] {
        guard let data = UserDefaults.standard.data(forKey: "findingReviewRecords"),
              let records = try? JSONDecoder().decode([FindingReviewRecord].self, from: data) else { return [:] }
        var result: [String: FindingReviewRecord] = [:]
        for record in records.prefix(500) {
            result[record.id] = record
        }
        return result
    }

    private static func loadLegacyWatchlist() -> [WatchlistRule] {
        guard let data = UserDefaults.standard.data(forKey: "watchlistRules"),
              let values = try? JSONDecoder().decode([WatchlistRule].self, from: data) else { return [] }
        var result: [WatchlistRule] = []
        for value in values {
            let rule = WatchlistRule(
                id: value.id,
                term: value.term,
                createdAt: value.createdAt,
                enabled: value.enabled
            )
            guard !rule.term.isEmpty else { continue }
            guard !result.contains(where: {
                WatchlistRule.canonical($0.term) == WatchlistRule.canonical(rule.term)
            }) else {
                continue
            }
            result.append(rule)
            if result.count == 32 { break }
        }
        return result
    }

    private static func sharedWatchlistFileVersion() -> String? {
        guard let attributes = try? FileManager.default.attributesOfItem(
            atPath: SharedWatchlistStore.sharedURL.path
        ) else { return nil }
        let date = (attributes[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
        let size = (attributes[.size] as? NSNumber)?.uint64Value ?? 0
        let fileNumber = (attributes[.systemFileNumber] as? NSNumber)?.uint64Value ?? 0
        return "\(fileNumber):\(date):\(size)"
    }

    private func synchronizeComparisonSelection() {
        if comparisonAfter.map({ !recentSessions.contains($0) }) ?? true {
            comparisonAfter = recentSessions.first
        }
        if comparisonBefore.map({ !recentSessions.contains($0) }) ?? true || comparisonBefore == comparisonAfter {
            comparisonBefore = recentSessions.first { $0 != comparisonAfter }
        }
    }

    private func runEngineAction(message: String, success: String, arguments: [String]) async {
        guard sessionURL != nil else { return }
        isLoading = true
        errorMessage = nil
        activityMessage = message
        defer { isLoading = false }
        do {
            _ = try await cli.run(arguments)
            activityMessage = success
            await reload()
            activityMessage = success
        } catch {
            errorMessage = error.localizedDescription
            activityMessage = "The requested operation failed."
        }
    }

    private static func fileTimestamp() -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd-HHmm"
        return formatter.string(from: Date())
    }


}
