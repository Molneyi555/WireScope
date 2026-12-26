import ActivityKit
import SwiftUI
import WidgetKit

@main
struct WireScopeWidgets: WidgetBundle {
    var body: some Widget { ProbeActivityWidget() }
}

struct ProbeActivityWidget: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: ProbeActivityAttributes.self) { context in
            HStack(spacing: 16) {
                Image(systemName: "waveform.path.ecg").font(.title).foregroundStyle(.teal)
                VStack(alignment: .leading, spacing: 4) {
                    Text("WireScope · \(context.attributes.host)").font(.headline).lineLimit(1)
                    Text(context.state.status).font(.subheadline)
                }
                Spacer()
                if let milliseconds = context.state.milliseconds {
                    Text("\(milliseconds) мс").monospacedDigit()
                } else {
                    Text(context.attributes.startedAt, style: .timer).monospacedDigit()
                }
            }.padding().activityBackgroundTint(.black).activitySystemActionForegroundColor(.white)
                .foregroundStyle(.white)
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Label("WireScope", systemImage: "waveform.path.ecg").foregroundStyle(.teal)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    if let milliseconds = context.state.milliseconds {
                        Text("\(milliseconds) мс").monospacedDigit()
                    } else { Text(context.attributes.startedAt, style: .timer) }
                }
                DynamicIslandExpandedRegion(.bottom) {
                    VStack(alignment: .leading) {
                        Text(context.attributes.host).font(.headline).lineLimit(1)
                        Text(context.state.status).font(.caption)
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
            } compactLeading: {
                Image(systemName: "waveform.path.ecg").foregroundStyle(.teal)
            } compactTrailing: {
                if context.state.milliseconds != nil { Image(systemName: context.state.successful == true ? "checkmark" : "exclamationmark.triangle") }
                else { ProgressView() }
            } minimal: {
                Image(systemName: "waveform.path.ecg").foregroundStyle(.teal)
            }
        }
    }
}
