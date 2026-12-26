import Foundation

enum AppLocalization {
    static var locale: Locale {
        let identifier = UserDefaults.standard.string(forKey: "appLanguage") ?? "system"
        return identifier == "system" ? .autoupdatingCurrent : Locale(identifier: identifier)
    }

    static func string(_ key: String.LocalizationValue) -> String {
        String(localized: key, bundle: .main, locale: locale)
    }

    static func status(_ value: String) -> String {
        switch value.lowercased() {
        case "healthy", "connected": string("Healthy")
        case "attention", "warning", "error", "advisory": string("Needs attention")
        case "unknown", "limited", "visible": string("Not enough data")
        case "observed": string("Observed")
        case "notice": string("Notice")
        default: value.replacingOccurrences(of: "_", with: " ").capitalized
        }
    }

    static func severity(_ value: String) -> String {
        switch value.lowercased() {
        case "critical": string("Critical")
        case "error": string("Error")
        case "warning": string("Warning")
        case "notice": string("Notice")
        case "info": string("Information")
        default: status(value)
        }
    }

    static func engineText(_ value: String) -> String {
        let localized = string(String.LocalizationValue(stringLiteral: value))
        if localized != value { return localized }
        return visibilityLimitation(value)
    }

    static func visibilityLimitation(_ value: String) -> String {
        switch value {
        case "encrypted_payloads_not_visible": string("Encrypted payloads are not visible")
        case "public_egress_not_observed_without_active_probe": string("Public egress is not observed without an active check")
        case "result_applies_to_selected_test_hosts": string("The result applies only to the selected test hosts")
        default: value.replacingOccurrences(of: "_", with: " ")
        }
    }
}

// Resolve the explicit app language in a SwiftPM test or the packaged macOS app.
enum NativeCatalog {
    private final class ResourceAnchor {}
    private static let russianStrings: Bundle? = {
        let anchor = Bundle(for: ResourceAnchor.self)
        let roots = [Bundle.main.resourceURL, anchor.resourceURL, Bundle.main.bundleURL,
                     Bundle.main.executableURL?.deletingLastPathComponent(),
                     anchor.bundleURL.pathExtension == "xctest" ? anchor.bundleURL.deletingLastPathComponent() : nil]
        return localizedBundle(roots: roots.compactMap { $0 })
    }()

    // Bundle.module traps if resources were omitted at packaging time. A
    // missing localization must never prevent navigation: fall back to English.
    static func localizedBundle(roots: [URL]) -> Bundle? {
        for root in roots {
            let url = root.appendingPathComponent("WireScopeMac_WireScopeMac.bundle", isDirectory: true)
            if let ru = Bundle(url: url)?.url(forResource: "ru", withExtension: "lproj") {
                return Bundle(url: ru)
            }
        }
        return nil
    }

    static func label(_ key: String, locale: Locale) -> String {
        guard locale.language.languageCode?.identifier == "ru", let bundle = russianStrings else { return key }
        return bundle.localizedString(forKey: key, value: key, table: nil)
    }

}
