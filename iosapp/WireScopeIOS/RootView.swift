import SwiftUI

struct RootView: View {
    var body: some View {
        TabView {
            Tab("Сейчас", systemImage: "waveform.path.ecg") { NavigationStack { OverviewView() } }
            Tab("Инструменты", systemImage: "square.grid.2x2") { NavigationStack { ToolsView() } }
            Tab("Журнал", systemImage: "clock") { NavigationStack { JournalView() } }
        }
        .tint(.teal)
    }
}

private struct OverviewView: View {
    @Environment(NetworkObserver.self) private var network
    @Environment(ProbeJournal.self) private var journal
    @Environment(DiagnosticStore.self) private var diagnostics

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 22) {
                VStack(alignment: .leading, spacing: 18) {
                    HStack {
                        Label("ВАШЕ ПОДКЛЮЧЕНИЕ", systemImage: "dot.radiowaves.left.and.right")
                            .font(.caption.weight(.semibold))
                        Spacer()
                        Image(systemName: network.isConnected ? "wifi" : "wifi.slash").font(.title2)
                    }.foregroundStyle(.white.opacity(0.8))
                    Text(network.updatedAt == nil ? "Наблюдаем за сетью" : network.interface)
                        .font(.system(.largeTitle, design: .rounded, weight: .bold))
                    Text(network.status).font(.subheadline)
                    Divider().overlay(.white.opacity(0.2))
                    Text(network.isConnected ? "Подключение есть. Проверим, отвечает ли нужный сайт?" : "Для сетевых проверок включите Wi-Fi или сотовые данные.")
                        .font(.subheadline).fixedSize(horizontal: false, vertical: true)
                    NavigationLink { ProbeView() } label: {
                        HStack { Text("Проверить сайт").bold(); Spacer(); Image(systemName: "arrow.up.right") }
                            .padding(15).background(.white.opacity(0.17), in: RoundedRectangle(cornerRadius: 14))
                    }.buttonStyle(.plain)
                }
                .foregroundStyle(.white).padding(24)
                .background(LinearGradient(colors: [Color(red: 0.08, green: 0.27, blue: 0.31), Color(red: 0.08, green: 0.42, blue: 0.43)], startPoint: .topLeading, endPoint: .bottomTrailing), in: RoundedRectangle(cornerRadius: 28))
                VStack(alignment: .leading, spacing: 14) {
                    Text("Быстрые проверки").font(.title3.bold())
                    ScopeCard {
                        NavigationLink { DiagnosticToolView(tool: .dns) } label: {
                            ToolRow(title: "Сайт не открывается?", subtitle: "Начните с проверки DNS", icon: "globe")
                        }.buttonStyle(.plain)
                        Divider()
                        NavigationLink { DiagnosticToolView(tool: .stability) } label: {
                            ToolRow(title: "Соединение прерывается?", subtitle: "Измерьте стабильность TCP", icon: "waveform.path.ecg", color: .indigo)
                        }.buttonStyle(.plain)
                    }
                }
                ScopeCard {
                    Text("Параметры сети").font(.headline)
                    LabeledContent("Экономия данных", value: network.updatedAt == nil ? "—" : (network.constrained ? "Включена" : "Выключена"))
                    LabeledContent("Лимитный канал", value: network.updatedAt == nil ? "—" : (network.expensive ? "Да" : "Нет"))
                    LabeledContent("Поддержка IPv6", value: network.updatedAt == nil ? "—" : (network.supportsIPv6 ? "Да" : "Нет"))
                    Text("Доступность сетевого пути ещё не подтверждает доступ в интернет.").font(.caption).foregroundStyle(.secondary)
                }
                if let result = journal.results.first {
                    ScopeCard {
                        Text("Последняя HTTPS-проверка").font(.headline)
                        Text(result.summary).font(.subheadline).textSelection(.enabled)
                        Text(result.date, style: .relative).font(.caption).foregroundStyle(.secondary)
                    }
                }
                if let record = diagnostics.records.first {
                    ScopeCard {
                        Text("Последний инструмент · \(record.tool.title)").font(.headline)
                        NavigationLink { ScrollView { ScopeCard { DiagnosticResultView(record: record) }.padding() } } label: {
                            ToolRow(title: record.target, subtitle: record.succeeded ? "Проверка выполнена" : "Нужна проверка", icon: record.tool.icon)
                        }.buttonStyle(.plain)
                    }
                }
                ScopeCard {
                    Text("Изменения подключения").font(.headline)
                    if network.events.isEmpty { Text("Ожидаем первое наблюдение").foregroundStyle(.secondary) }
                    ForEach(network.events.prefix(5)) { event in
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "circle.fill").font(.system(size: 7)).foregroundStyle(.teal).padding(.top, 6)
                            VStack(alignment: .leading, spacing: 4) {
                                Text(event.summary).font(.subheadline)
                                Text(event.date, style: .time).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            }.padding(20)
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .navigationTitle("WireScope")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                NavigationLink { CapabilitiesView() } label: { Label("О приложении", systemImage: "info.circle") }
            }
        }
    }
}

struct ProbeView: View {
    @Environment(ProbeJournal.self) private var journal
    @State private var address = ""
    @State private var probeTask: Task<Void, Never>?
    @FocusState private var editingAddress: Bool

    private var recentHosts: [String] {
        var seen = Set<String>()
        return Array(journal.results.compactMap { result in
            seen.insert(result.host.lowercased()).inserted ? result.host : nil
        }.prefix(5))
    }

    private func selectHost(_ host: String) {
        var components = URLComponents()
        components.scheme = "https"
        components.host = host
        components.path = "/"
        if let url = components.url { address = url.absoluteString }
    }

    var body: some View {
        Form {
            Section {
                TextField("example.com или https://example.com", text: $address)
                    .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    .accessibilityLabel("HTTPS-адрес сайта").focused($editingAddress)
                Button {
                    editingAddress = false
                    probeTask = Task { await journal.run(address) }
                } label: {
                    HStack {
                        Text(journal.isRunning ? "Проверяем…" : "Отправить HTTPS-запрос")
                        Spacer()
                        if journal.isRunning { ProgressView() } else { Image(systemName: "arrow.up.right") }
                    }
                }.disabled(journal.isRunning || address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                if journal.isRunning {
                    Button("Отменить проверку", role: .cancel) { probeTask?.cancel() }
                }
            } header: { Text("Проверка сайта") } footer: {
                Text("Введите домен — HTTPS добавится автоматически. Проверяем ответ сайта HEAD-запросом, без перехода по перенаправлениям. Время запроса — не ping и не скорость интернета. Имя сайта будет видно в Live Activity.")
            }
            if let message = journal.message { Section { Text(message).foregroundStyle(.orange) } }
            if !recentHosts.isEmpty {
                Section {
                    ForEach(recentHosts, id: \.self) { host in
                        Button { selectHost(host) } label: {
                            Label(host, systemImage: "arrow.up.left")
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .disabled(journal.isRunning)
                        .accessibilityHint("Подставить HTTPS-адрес сайта в поле проверки")
                    }
                } header: {
                    Text("Недавние сайты")
                } footer: {
                    Text("Выберите сайт, затем нажмите «Отправить HTTPS-запрос». Подставляется главная страница на стандартном HTTPS-порту; прежний путь и порт не сохраняются.")
                }
            }
            if let result = journal.results.first {
                Section("Последний результат") { ResultDetails(result: result) }
            }
        }
        .navigationTitle("Диагностика")
        .onDisappear { probeTask?.cancel() }
    }
}

private struct JournalView: View {
    @Environment(DiagnosticStore.self) private var diagnostics
    @Environment(ProbeJournal.self) private var journal
    @State private var search = ""
    @State private var filter = ResultFilter.all
    @State private var confirmClear = false

    private enum ResultFilter: String, CaseIterable, Identifiable {
        case all = "Все", successful = "HTTP 2xx–3xx", failed = "Ошибки"
        var id: String { rawValue }
    }

    private var filteredDiagnostics: [DiagnosticRecord] {
        diagnostics.records.filter { search.isEmpty || $0.target.localizedCaseInsensitiveContains(search) || $0.tool.title.localizedCaseInsensitiveContains(search) }
    }

    private var filtered: [ProbeResult] {
        journal.results.filter { result in
            (search.isEmpty || result.host.localizedCaseInsensitiveContains(search)) &&
            (filter == .all || (filter == .successful ? result.isSuccessful : !result.isSuccessful))
        }
    }

    var body: some View {
        List {
            if let message = journal.message { Text(message).foregroundStyle(.orange) }
            if let message = diagnostics.message { Text(message).foregroundStyle(.orange) }
            Section("Инструменты") {
                ForEach(filteredDiagnostics) { record in
                    NavigationLink {
                        ScrollView { ScopeCard { DiagnosticResultView(record: record) }.padding() }
                            .background(Color(uiColor: .systemGroupedBackground)).navigationTitle(record.tool.title)
                    } label: {
                        VStack(alignment: .leading, spacing: 5) {
                            Label(record.target, systemImage: record.tool.icon).font(.headline)
                            Text(record.tool.title + " · " + (record.succeeded ? "Выполнено" : "Нужна проверка"))
                                .font(.caption).foregroundStyle(record.succeeded ? .secondary : Color.orange)
                            Text(record.date, format: .dateTime.day().month().hour().minute()).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }.onDelete { offsets in
                    let snapshot = filteredDiagnostics
                    diagnostics.delete(ids: Set(offsets.map { snapshot[$0].id }))
                }
                if filteredDiagnostics.isEmpty { Text("Нет результатов инструментов").foregroundStyle(.secondary) }
            }
            if !journal.results.isEmpty {
                Section("HTTPS · фильтр и сводка") {
                    Picker("Показать", selection: $filter) {
                        ForEach(ResultFilter.allCases) { Text($0.rawValue).tag($0) }
                    }
                    LabeledContent("Проверок", value: String(filtered.count))
                    LabeledContent("Ответов HTTP 2xx–3xx", value: String(filtered.filter(\.isSuccessful).count))
                    if !filtered.isEmpty {
                        LabeledContent("Среднее время запроса", value: "\(Int(filtered.map(\.elapsedMilliseconds).reduce(0, +) / Double(filtered.count))) мс")
                    }
                }
            }
            Section {
                ForEach(filtered) { result in
                    NavigationLink {
                        Form { ResultDetails(result: result) }.navigationTitle(result.host)
                    } label: {
                        HStack(alignment: .top) {
                            Image(systemName: result.isSuccessful ? "checkmark.circle" : "exclamationmark.triangle")
                                .foregroundStyle(result.isSuccessful ? .teal : .orange)
                                .accessibilityLabel(result.isSuccessful ? "HTTP 2xx–3xx" : "Ошибка")
                            VStack(alignment: .leading, spacing: 5) {
                                Text(result.host).font(.headline)
                                Text(result.summary).font(.caption).foregroundStyle(.secondary)
                                Text(result.date, format: .dateTime.day().month().hour().minute()).font(.caption)
                            }
                        }
                    }
                }.onDelete { offsets in
                    let snapshot = filtered
                    journal.delete(ids: Set(offsets.map { snapshot[$0].id }))
                }
                if filtered.isEmpty {
                    ContentUnavailableView(
                        journal.results.isEmpty ? "HTTPS-проверок пока нет" : "Ничего не найдено",
                        systemImage: journal.results.isEmpty ? "clock" : "magnifyingglass",
                        description: Text(journal.results.isEmpty ? "Запустите проверку сайта. Результаты останутся на iPhone." : "Измените поиск или фильтр."))
                }
            }
        }
        .searchable(text: $search, prompt: "Сайт, IP или инструмент")
        .navigationTitle("Журнал")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    ShareLink(item: "WireScope — журнал проверок\n" + (filtered.map(\.report) + filteredDiagnostics.map(\.report)).joined(separator: "\n\n")) {
                        Label("Поделиться выборкой", systemImage: "square.and.arrow.up")
                    }.disabled(filtered.isEmpty && filteredDiagnostics.isEmpty)
                    Button("Очистить журнал", systemImage: "trash", role: .destructive) { confirmClear = true }
                        .disabled(journal.results.isEmpty && diagnostics.records.isEmpty)
                } label: { Label("Действия с журналом", systemImage: "ellipsis.circle") }
            }
            ToolbarItem(placement: .topBarLeading) { EditButton() }
        }
        .confirmationDialog("Удалить все результаты проверок?", isPresented: $confirmClear, titleVisibility: .visible) {
            Button("Удалить всё", role: .destructive) { journal.delete(ids: Set(journal.results.map(\.id))); diagnostics.delete(ids: Set(diagnostics.records.map(\.id))) }
        } message: { Text("Это действие нельзя отменить.") }
    }
}

private struct ResultDetails: View {
    let result: ProbeResult
    var body: some View {
        LabeledContent("Сайт", value: result.host)
        LabeledContent("HTTP", value: result.statusCode.map(String.init) ?? "Нет ответа")
        LabeledContent("Время запроса", value: "\(Int(result.elapsedMilliseconds)) мс")
        if let failure = result.failure { Text(failure).foregroundStyle(.orange) }
        Text("HTTP-код — ответ сервера. Например, 405 может означать, что сайт не поддерживает HEAD, даже если работает в браузере.")
            .font(.caption).foregroundStyle(.secondary)
        ShareLink(item: result.report) { Label("Поделиться результатом", systemImage: "square.and.arrow.up") }
    }
}

private struct CapabilitiesView: View {
    var body: some View {
        List {
            Section("WireScope для iPhone") {
                Text("Наблюдать → Проверять → Объяснять").font(.headline)
                Text("Нативное приложение для iOS 18 и новее. Без аккаунта и облачного сервиса WireScope.")
            }
            Section("Доступно") {
                Label("Состояние сетевого пути", systemImage: "wifi")
                Label("Изменения подключения в открытом приложении", systemImage: "arrow.triangle.2.circlepath")
                Label("Ручная HTTPS-проверка", systemImage: "network")
                Label("DNS: адреса IPv4 и IPv6", systemImage: "globe")
                Label("TCP-порт и серия из 6 замеров", systemImage: "waveform.path.ecg")
                Label("IPv4-калькулятор подсетей", systemImage: "number.square")
                Label("Live Activities и Dynamic Island", systemImage: "livephoto")
                Label("Поиск, фильтры и статистика проверок", systemImage: "line.3.horizontal.decrease")
                Label("Локальный журнал и экспорт выборки", systemImage: "tray")
            }
            Section("Границы наблюдения") {
                Text("Приложение не показывает соединения других приложений, состояние защиты VPN или расшифрованный HTTPS-трафик.")
                Text("Наблюдение приостанавливается, когда приложение не активно. Последние 200 изменений подключения хранятся в памяти; до 200 HTTPS-проверок и 200 результатов инструментов — в локальном журнале.")
                Text("Журнал сохраняет имя сайта, время, HTTP-код и длительность. Инструменты также сохраняют введённый адрес, порт, DNS-ответы и результаты замеров. Полный URL, заголовки и содержимое ответа не сохраняются. При отправке сводки имя сайта будет видно получателю.")
            }
        }.navigationTitle("Возможности")
    }
}
