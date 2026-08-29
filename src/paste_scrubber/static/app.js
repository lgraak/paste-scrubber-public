(() => {
  "use strict";

  const sourceText = document.querySelector("#source-text");
  const scanButton = document.querySelector("#scan-button");
  const destroyButton = document.querySelector("#destroy-button");
  const status = document.querySelector("#status");
  const findingCount = document.querySelector("#finding-count");
  const findingsContainer = document.querySelector("#findings");
  const showContextControl = document.querySelector("#show-context");

  let activeRequest = null;
  let findings = [];
  let showContext = true;
  let workspaceGeneration = 0;

  const findingLabels = {
    ipv4_rfc1918: "RFC1918 IPv4 address",
    ipv4_loopback: "loopback IPv4 address",
    ipv4_link_local: "link-local IPv4 address",
    ipv4_shared: "carrier-grade NAT IPv4 address",
    ipv4_multicast: "multicast IPv4 address",
    ipv4_unspecified: "unspecified IPv4 address",
    ipv4_documentation: "documentation IPv4 address",
    ipv4_global: "globally routable IPv4 address",
    ipv4_special: "special-use IPv4 address",
    ipv6_unique_local: "unique-local IPv6 address",
    ipv6_link_local: "link-local IPv6 address",
    ipv6_loopback: "loopback IPv6 address",
    ipv6_ipv4_mapped: "IPv4-mapped IPv6 address",
    ipv6_multicast: "multicast IPv6 address",
    ipv6_unspecified: "unspecified IPv6 address",
    ipv6_documentation: "documentation IPv6 address",
    ipv6_global: "globally routable IPv6 address",
    ipv6_special: "special-use IPv6 address",
    email_address: "email address",
    fqdn: "fully qualified hostname",
    unc_path: "UNC path",
    windows_path: "Windows path",
    posix_path: "POSIX path",
    mac_address: "MAC address",
    uuid: "UUID",
  };

  const clearFindings = () => {
    findings = [];
    findingCount.textContent = "";
    findingsContainer.replaceChildren();
  };

  const appendFindingGroup = (title, description, items, className) => {
    const group = document.createElement("section");
    group.className = `finding-group ${className}`;

    const heading = document.createElement("h3");
    heading.textContent = title;
    group.append(heading);

    const guidance = document.createElement("p");
    guidance.className = "finding-guidance";
    guidance.textContent = description;
    group.append(guidance);

    if (items.length === 0) {
      const empty = document.createElement("p");
      empty.className = "empty-result";
      empty.textContent = `No ${title.toLowerCase()} findings.`;
      group.append(empty);
      findingsContainer.append(group);
      return group;
    }

    const list = document.createElement("ol");
    list.className = "finding-list";
    for (const finding of items) {
      const item = document.createElement("li");
      const label = finding.kind.startsWith("gitleaks:")
        ? `Gitleaks secret (${finding.kind.slice("gitleaks:".length)})`
        : (findingLabels[finding.kind] ?? finding.kind.replaceAll("_", " "));
      item.className = `finding finding-${finding.severity}`;
      item.textContent = `${label}: UTF-16 range ${finding.start}–${finding.end}.`;
      list.append(item);
    }
    group.append(list);
    findingsContainer.append(group);
    return group;
  };

  const renderFindings = () => {
    findingsContainer.replaceChildren();
    const secrets = findings.filter((finding) => finding.severity === "high");
    const context = findings.filter((finding) => finding.severity === "informational");
    const secretLabel = secrets.length === 1 ? "secret" : "secrets";
    findingCount.textContent = `${secrets.length} ${secretLabel} · ${context.length} context`;

    if (findings.length === 0) {
      const empty = document.createElement("p");
      empty.className = "empty-result";
      empty.textContent =
        "No findings returned. This does not prove the text is safe or anonymous.";
      findingsContainer.append(empty);
      return;
    }

    appendFindingGroup(
      "Secrets",
      "Security-significant findings that require attention.",
      secrets,
      "secret-group",
    );
    const contextGroup = appendFindingGroup(
      "Context",
      "Potentially identifying or infrastructure-specific information. " +
        "Review whether it is necessary for your current task.",
      context,
      "context-group",
    );
    contextGroup.hidden = !showContext;
  };

  const destroyWorkspace = () => {
    workspaceGeneration += 1;
    if (activeRequest !== null) {
      activeRequest.abort();
      activeRequest = null;
    }

    sourceText.value = "";
    sourceText.readOnly = false;
    scanButton.disabled = false;
    showContext = true;
    showContextControl.checked = true;
    status.textContent = "";
    clearFindings();
    sourceText.focus();
  };

  const scan = async () => {
    const generation = workspaceGeneration;
    const canonicalText = sourceText.value;
    const requestController = new AbortController();
    activeRequest = requestController;

    sourceText.readOnly = true;
    scanButton.disabled = true;
    status.textContent = "Scanning…";
    clearFindings();

    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: canonicalText }),
        cache: "no-store",
        credentials: "same-origin",
        signal: requestController.signal,
      });
      const payload = await response.json();

      if (generation !== workspaceGeneration) {
        return;
      }

      if (!response.ok) {
        status.textContent = payload?.error?.message ??
          "Secret scan did not complete. Treat this paste as unsafe.";
        return;
      }

      if (payload?.secret_scan?.status !== "complete") {
        status.textContent = "Secret scan did not complete. Treat this paste as unsafe.";
        return;
      }

      findings = Array.isArray(payload.findings) ? payload.findings : [];
      renderFindings();
      status.textContent = "Scan complete. Review the result before sharing text.";
    } catch (error) {
      if (error.name !== "AbortError" && generation === workspaceGeneration) {
        status.textContent = "Secret scan did not complete. Treat this paste as unsafe.";
      }
    } finally {
      if (generation === workspaceGeneration) {
        activeRequest = null;
        sourceText.readOnly = false;
        scanButton.disabled = false;
      }
    }
  };

  scanButton.addEventListener("click", scan);
  destroyButton.addEventListener("click", destroyWorkspace);
  showContextControl.addEventListener("change", () => {
    showContext = showContextControl.checked;
    if (findings.length > 0) {
      renderFindings();
    }
  });
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) {
      destroyWorkspace();
    }
  });

  destroyWorkspace();
})();
