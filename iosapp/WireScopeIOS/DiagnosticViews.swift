import SwiftUI
import Charts
import UniformTypeIdentifiers

struct ScopeCard<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 16) { content }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(20)
            .background(Color(uiColor: .secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 24))
    }
}

struct ToolRow: View {
    let title: String
    let subtitle: String
    let icon: String
    var color: Color = .teal
    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: icon).font(.title2).foregroundStyle(color)
                .frame(width: 48, height: 48).background(color.opacity(0.12), in: RoundedRectangle(cornerRadius: 15))
            VStack(alignment: .leading, spacing: 5) {
                Text(title).font(.headline).foregroundStyle(.primary)
                Text(subtitle).font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
            Image(systemName: "chevron.right").font(.caption.bold()).foregroundStyle(.tertiary)
        }.padding(.vertical, 5).frame(minHeight: 60)
    }
}

struct ToolsView: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Text("Найдите причину, шаг за шагом.")
                    .font(.title3).foregroundStyle(.secondary)
                ScopeCard {
                    Text("САЙТ И ПОДКЛЮЧЕНИЕ").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    NavigationLink { ProbeView() } label: {
                        ToolRow(title: "Проверка HTTPS", subtitle: "Ответ сайта и время запроса", icon: "lock.shield", color: .blue)
                    }.buttonStyle(.plain)
                    ForEach(DiagnosticTool.allCases.filter { $0 != .subnet }) { tool in
                        Divider()
                        NavigationLink { DiagnosticToolView(tool: tool) } label: {
                            ToolRow(title: tool.title, subtitle: tool.subtitle, icon: tool.icon)
                        }.buttonStyle(.plain)
                    }
                }
                ScopeCard {
                    Text("БЕЗ ПОДКЛЮЧЕНИЯ").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    NavigationLink { OfflinePacketReviewView() } label: {
                        ToolRow(title: "Отчёт о пакетах", subtitle: "Открыть сводку WireScope без захвата трафика", icon: "doc.text.magnifyingglass", color: .indigo)
                    }.buttonStyle(.plain)
                    Divider()
                    NavigationLink { OfflineHARComparisonView() } label: {
                        ToolRow(title: "Сравнение HAR", subtitle: "До и после: шесть показателей из сводки SDK", icon: "chart.bar.xaxis", color: .indigo)
                    }.buttonStyle(.plain)
                    Divider()
                    NavigationLink { OfflineBudgetReceiptView() } label: {
                        ToolRow(title: "Лимиты записи", subtitle: "Проверки CI: запросы, ошибки HTTP и байты", icon: "checklist", color: .indigo)
                    }.buttonStyle(.plain)
                    Divider()
                    NavigationLink { DiagnosticToolView(tool: .subnet) } label: {
                        ToolRow(title: DiagnosticTool.subnet.title, subtitle: DiagnosticTool.subnet.subtitle, icon: DiagnosticTool.subnet.icon, color: .indigo)
                    }.buttonStyle(.plain)
                }
                Label("Запросы запускаются только по нажатию. История остаётся на iPhone.", systemImage: "hand.raised")
                    .font(.footnote).foregroundStyle(.secondary).padding(.horizontal, 4)
            }.padding(20)
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .navigationTitle("Инструменты")
    }
}

struct DiagnosticToolView: View {
    let tool: DiagnosticTool
    @Environment(DiagnosticStore.self) private var store
    @State private var input = ""
    @State private var port = "443"
    @FocusState private var editing: Bool

    private var isRunning: Bool { store.runningTool == tool }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                ScopeCard {
                    Label(tool.subtitle, systemImage: tool.icon).font(.headline)
                    TextField(tool == .subnet ? "192.168.1.10/24" : "example.com или IP-адрес", text: $input)
                        .keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                        .padding(14).background(Color(uiColor: .tertiarySystemFill), in: RoundedRectangle(cornerRadius: 12))
                        .accessibilityLabel(tool == .subnet ? "IPv4-подсеть" : "Домен или IP-адрес").focused($editing)
                        .disabled(store.runningTool != nil)
                    if tool == .tcp || tool == .stability {
                        HStack {
                            Text("Порт").foregroundStyle(.secondary)
                            TextField("443", text: $port).keyboardType(.numberPad).multilineTextAlignment(.trailing)
                                .accessibilityLabel("TCP-порт").focused($editing)
                        }.disabled(store.runningTool != nil)
                        ScrollView(.horizontal, showsIndicators: false) {
                          HStack {
                            ForEach([22, 80, 443, 8080], id: \.self) { value in
                                Button(String(value)) { port = String(value) }.buttonStyle(.bordered).tint(port == String(value) ? .teal : .gray)
                            }
                          }
                        }.disabled(store.runningTool != nil)
                    }
                    Button {
                        editing = false
                        store.start(tool: tool, input: input, port: port)
                    } label: {
                        Label(tool == .subnet ? "Рассчитать подсеть" : "Начать проверку", systemImage: "play.fill")
                            .frame(maxWidth: .infinity).padding(.vertical, 8)
                    }.buttonStyle(.borderedProminent).disabled(store.runningTool != nil || input.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    Text(tool.explanation).font(.footnote).foregroundStyle(.secondary)
                }
                if let message = store.message {
                    Label(message, systemImage: "exclamationmark.circle").foregroundStyle(.orange).font(.subheadline)
                }
                if isRunning {
                    ScopeCard {
                        HStack { ProgressView(); Text(store.progress).font(.headline); Spacer() }
                        if tool == .stability {
                            ProgressView(value: Double(store.samples.count), total: 6)
                            SampleChart(samples: store.samples)
                        }
                        Button("Остановить", role: .cancel) { store.cancel() }.buttonStyle(.bordered)
                    }
                } else if let record = store.latest, record.tool == tool {
                    ScopeCard { DiagnosticResultView(record: record) }
                }
                if !isRunning && store.latest?.tool != tool {
                    Label("\(tool == .subnet ? "Расчёт" : "Результат") появится здесь и сохранится в журнале.", systemImage: "clock.arrow.circlepath")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }.padding(20)
        }
        .background(Color(uiColor: .systemGroupedBackground))
        .navigationTitle(tool.title).navigationBarTitleDisplayMode(.inline)
        .onDisappear { if isRunning { store.cancel() } }
    }
}

struct SampleChart: View {
    let samples: [DiagnosticSample]
    private var statistics: SampleStatistics { SampleStatistics(samples: samples) }
    var body: some View {
        if !samples.isEmpty {
            Chart(samples) { sample in
                if let duration = sample.measuredLatency {
                    BarMark(x: .value("Попытка", String(sample.number)), y: .value("мс", duration))
                        .foregroundStyle(.teal.gradient).cornerRadius(5)
                        .accessibilityLabel("Попытка \(sample.number): \(Int(duration)) миллисекунд")
                } else {
                    PointMark(x: .value("Попытка", String(sample.number)), y: .value("мс", 0))
                        .foregroundStyle(.orange).symbol(.cross)
                        .accessibilityLabel("Попытка \(sample.number): ошибка")
                }
            }.chartYAxisLabel("мс").frame(height: 150)
            HStack(alignment: .top, spacing: 20) {
                metric("Среднее", value: statistics.mean.map { "\(Int($0)) мс" } ?? "—")
                metric("Разброс", value: statistics.spread.map { "\(Int($0)) мс" } ?? "—")
                metric("Ошибки", value: "\(statistics.failures)/\(samples.count)")
            }
            Text("Среднее и разброс рассчитаны только для успешных соединений.").font(.caption).foregroundStyle(.secondary)
        }
    }
    private func metric(_ title: String, value: String) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(value).font(.headline).monospacedDigit()
            Text(title).font(.caption).foregroundStyle(.secondary)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct DiagnosticResultView: View {
    let record: DiagnosticRecord
    var body: some View {
        Label(record.succeeded ? "Проверка выполнена" : "Нужна проверка", systemImage: record.succeeded ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
            .font(.headline).foregroundStyle(record.succeeded ? .teal : .orange)
        Text(record.target).font(.title3.bold()).textSelection(.enabled)
        Text(record.advice).font(.subheadline)
        ForEach(record.values, id: \.self) { Text($0).font(.callout.monospaced()).textSelection(.enabled) }
        if record.tool == .stability { SampleChart(samples: record.samples) }
        ForEach(record.samples) { sample in
            HStack(alignment: .top) {
                Text("\(sample.number)").font(.caption.monospaced()).foregroundStyle(.secondary)
                Text(sample.measuredLatency.map { "Соединение установлено · \(Int($0)) мс" } ?? sample.error ?? "Нет ответа")
                    .font(.subheadline).foregroundStyle(sample.measuredLatency != nil ? Color.primary : .orange)
            }
        }
        Text(record.date, format: .dateTime.day().month().hour().minute()).font(.caption).foregroundStyle(.secondary)
        ShareLink(item: record.report) { Label("Поделиться результатом", systemImage: "square.and.arrow.up") }
    }
}

// Shared picker lifecycle for the three minimized receipt types. The model
// discards obsolete results on navigation, replacement or a selection error.
private struct ReceiptFilePicker<Report: Sendable>: ViewModifier {
    @Binding var choosing: Bool
    @Binding var selection: ReceiptSelection<Report>
    let read: @Sendable (URL) throws -> Report

    func body(content: Content) -> some View {
        content
            .fileImporter(isPresented: $choosing, allowedContentTypes: [.json]) { result in
                switch result {
                case .failure(let error): selection.pickerFailed(error)
                case .success(let url):
                    let token = selection.begin()
                    let reader = read
                    Task {
                        let outcome = await Task.detached(priority: .userInitiated) {
                            let scoped = url.startAccessingSecurityScopedResource()
                            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                            return Result { try reader(url) }
                        }.value
                        selection.finish(token, with: outcome)
                    }
                }
            }
            .onDisappear { selection.clear() }
    }
}

// At accessibility sizes allow values and long labels to use the whole row.
private struct ReceiptValueRow: View {
    @Environment(\.dynamicTypeSize) private var size
    let label: String
    let value: String
    init(_ label: String, value: String) { self.label = label; self.value = value }

    var body: some View {
        Group {
            if size.isAccessibilitySize {
                VStack(alignment: .leading, spacing: 4) {
                    Text(label)
                    Text(value).foregroundStyle(.secondary)
                }.fixedSize(horizontal: false, vertical: true)
            } else {
                LabeledContent(label, value: value)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text(label))
        .accessibilityValue(Text(value))
    }
}

private struct OfflinePacketReviewView: View {
    @State private var choosing = false
    @State private var selection = ReceiptSelection<OfflinePacketReview>()

    var body: some View {
        List {
            Section {
                Button("Открыть JSON из Файлов") { choosing = true }.disabled(selection.busy)
                if selection.busy { ProgressView("Проверка отчёта…") }
                if let issue = selection.issue {
                    Label(issue.message(invalid: "Нужна полная сводка пакетов WireScope SDK версии 1. Исходные захваты не поддерживаются."), systemImage: "exclamationmark.triangle")
                }
            } footer: {
                Text("Только сводка review_packet_file до 16 КиБ. Выберите уже загруженный файл. Содержимое пакетов не открывается; в журнал ничего не записывается.")
            }
            if let r = selection.report {
                Section("Заголовки") {
                    ReceiptValueRow("Формат", value: r.container)
                    ReceiptValueRow("Всего записей", value: String(r.frames))
                    ReceiptValueRow("Заголовки прочитаны", value: String(r.headersDecoded))
                    ReceiptValueRow("Только усечённый заголовок", value: String(r.truncatedHeaderOnly))
                    ReceiptValueRow("Прочий статус", value: String(r.otherHeaders))
                    ReceiptValueRow("Усечены при захвате¹", value: String(r.truncated))
                    Text("¹ Это пересекающийся признак, а не дополнительные записи.").font(.footnote)
                }
                Section("Время записей") {
                    ReceiptValueRow("Указано", value: String(r.wall))
                    ReceiptValueRow("Оценка", value: String(r.estimated))
                    ReceiptValueRow("Неизвестно", value: String(r.unknown))
                    ReceiptValueRow("Не нормализовано", value: String(r.notNormalized))
                }
                Section("Чего сводка не показывает") {
                    Text("Число HTTP-запросов и приложения-владельцы неизвестны, даже если в сводке ноль записей.")
                }
            }
        }
        .navigationTitle("Отчёт о пакетах")
        .modifier(ReceiptFilePicker(choosing: $choosing, selection: $selection, read: OfflinePacketReview.read))
    }
}

private struct OfflineHARComparisonView: View {
    @State private var choosing = false
    @State private var selection = ReceiptSelection<OfflineHARComparison>()

    private func title(_ m: OfflineHARComparison.Metric) -> String {
        switch m {
        case .requests: "Запросы"; case .errors: "Ответы HTTP 4xx/5xx"; case .span: "Интервал запросов, мс"
        case .load: "Событие onLoad, мс"; case .body: "Тела ответов, байт"; case .transfer: "Передача ответов, байт"
        }
    }
    private func basis(_ b: OfflineHARComparison.Basis) -> String {
        switch b { case .chromium: "размер передачи Chromium"; case .components: "сумма полей HAR"; case .mixed: "смешанный или неизвестный" }
    }
    private func difference(_ r: OfflineHARComparison.Row) -> String {
        switch r.state {
        case .measured: return r.delta?.text ?? "Нет данных"
        case .unavailable: return "Недостаточно данных"
        case .unconfirmed: return "Нагрузка не подтверждена"
        case .incompatible: return "Методы подсчёта несопоставимы"
        }
    }
    var body: some View {
        List {
            Section {
                Button("Открыть сводку из Файлов") { choosing = true }.disabled(selection.busy)
                if selection.busy { ProgressView("Проверка…") }
                if let issue = selection.issue {
                    Label(issue.message(invalid: "Нужна поддерживаемая сводка сравнения HAR WireScope SDK версии 1."), systemImage: "exclamationmark.triangle")
                }
            } footer: {
                Text("Только локальный JSON из compare_har_files (до 16 КиБ), не сам HAR. В журнал ничего не сохраняется.")
            }
            if let report = selection.report {
                Section("Сопоставимость") {
                    Text(report.confirmed ? "Автор сводки указал одинаковую нагрузку. Это не независимая проверка." : "Автор не подтвердил одинаковую нагрузку. Показаны значения без разницы.")
                    ReceiptValueRow("Метод передачи до", value:basis(report.beforeBasis))
                    ReceiptValueRow("Метод передачи после", value:basis(report.afterBasis))
                }
                ForEach(report.rows, id:\.metric.rawValue) { row in
                    Section(title(row.metric)) {
                        ReceiptValueRow("До", value:row.before?.text ?? "Нет данных")
                        ReceiptValueRow("После", value:row.after?.text ?? "Нет данных")
                        ReceiptValueRow("Разница (после − до)", value:difference(row))
                    }
                }
            }
        }
        .navigationTitle("Сравнение HAR")
        .modifier(ReceiptFilePicker(choosing: $choosing, selection: $selection, read: OfflineHARComparison.read))
    }
}

private struct OfflineBudgetReceiptView: View {
    @State private var choosing = false
    @State private var selection = ReceiptSelection<OfflineBudgetReceipt>()

    private func title(_ p: OfflineBudgetReceipt.Policy) -> String {
        switch p { case .requests: "Запросы"; case .errors: "Ответы HTTP 4xx/5xx"; case .transfer: "Передача, байт" }
    }
    var body: some View {
        List {
            Section {
                Button("Открыть отчёт из Файлов") { choosing = true }.disabled(selection.busy)
                if selection.busy { ProgressView("Проверка…") }
                if let issue = selection.issue {
                    Label(issue.message(invalid: "Результат неизвестен: нужен поддерживаемый минимальный отчёт WireScope budget версии 1."), systemImage: "exclamationmark.triangle")
                }
            } footer: {
                Text("Только выбранный JSON из budget --summary-json, до 16 КиБ. Поддерживаются целые лимиты запросов, ошибок HTTP и байтов. Без записи в журнал.")
            }
            if let report = selection.report {
                Section("Результат по отчёту") {
                    Text(report.passed ? "PASS: все указанные лимиты соблюдены." : "FAIL: хотя бы один лимит превышен.")
                    Text("Проверяется согласованность отчёта, а не исходная запись.").font(.footnote)
                }
                ForEach(report.checks, id:\.policy.rawValue) { row in
                    Section(title(row.policy)) {
                        ReceiptValueRow("Проверка", value:row.passed ? "PASS" : "FAIL")
                        ReceiptValueRow("Фактически", value:String(row.actual))
                        ReceiptValueRow("Не более", value:String(row.limit))
                        ReceiptValueRow("Превышение", value:String(row.overage))
                    }
                }
            } else if !selection.busy {
                Section("Нет результата") {
                    Text("Без подтверждённого отчёта результат неизвестен. Если показателя нет или входные данные неверны, CLI может не создать файл.")
                }
            }
        }
        .navigationTitle("Лимиты записи")
        .modifier(ReceiptFilePicker(choosing: $choosing, selection: $selection, read: OfflineBudgetReceipt.read))
    }
}
