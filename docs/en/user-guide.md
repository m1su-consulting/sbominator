# User guide

*Svenska: [user-guide.md](../user-guide.md)*

For the people who use SBOMinator day to day: security staff who allow and block dependencies, licence
reviewers who approve licences, and everyone who only reads. Installing and running the system is in
[install.md](install.md); managing users, keys and settings is in the [administrator guide](admin-guide.md).

> The roles are **security**, **license**, **read** and **admin**, and they combine. Before 1.0 security was called
> `owner` and read `reporter`. Sections marked *1.0* describe features that come with version 1.0.0.

## 1. What SBOMinator does

Every build sends a list of its dependencies, an SBOM, to SBOMinator and gets a verdict back: **allowed** or
**blocked**. You decide what is allowed. Everything you have not decided on is let through, but shown as
**unverified** and marked **new**, so you can see what has come in and decide in your own time.

A dependency is identified by its *purl*, for example `pkg:npm/lodash@4.17.21` or
`pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`. The UI shows names without the `pkg:` prefix.

## 2. Signing in

Open SBOMinator in a browser. With single sign-on, choose **Sign in with SSO** and sign in as you do elsewhere in
your organisation. What you may do depends on your groups. If you are told you have no access, ask an
administrator to link one of your groups to a role.

Local accounts sign in with the user name and password form. Change your password under **Account**.

| Role | May |
| --- | --- |
| read | See everything: dependencies, projects, rules, history |
| security | Also allow and block dependencies, and receive security notices |
| license | Also approve licences, and receive licence notices |
| admin | Manage users, keys and settings; see the [administrator guide](admin-guide.md) |

A person can have several roles, for example both security and license.

## 3. The pages

| Page | What it shows |
| --- | --- |
| **Overview** | The newest unreviewed dependencies, projects that use blocked dependencies, known vulnerabilities in use and the latest SBOMs |
| **Dependencies** | Every package, with type, status, whether it is new and where it comes from. Filter by the dependency's path from the start (`org`, then `org.spring`), licence from the start of its name (`apache`, `gpl`), with suggestions as you type, and by type, status, origin and *new*, or search freely (from the start of a word) in the box on the right; the list updates as you type. *Open in Dependencies* on a project's page shows only that project's packages |
| **Namespaces** | A tree per ecosystem (maven groups, npm scopes, Go paths) with counts of new and blocked packages at each level |
| **Rules** | Every rule in one place: namespace rules, package decisions and version rules, and a form to add one |
| **Projects** | Every project that has sent an SBOM, its current dependencies and its SBOM history |
| **History** | Every decision and administrative change: who, when and why |
| **Licences** | Licences in use, which projects and packages use them, the licence rules, and which projects the policy blocks (or would block) |

![Dependencies: every package with type, licence and status, filters, and selection for deciding on many at once](../images/packages.png)

## 4. Deciding on dependencies (security role)

### What can be decided

- A **package** (`npm lodash`): applies to every version.
- A **version** (`lodash 4.17.20`): overrides the package's decision for that version only.
- A **version range** (`<2.17.1`, or `>=2.0.0|<2.17.1`): every version in the range. Versions are compared the way
  each ecosystem orders them.
- A **namespace** (`org.springframework`, `@acme`): everything under it, also packages never seen before.
  `org.springframework` covers `org.springframework.boot` but not `org.springframeworkx`.

When several rules apply, the most specific one wins: an exact version, then a version range (a blocking range
wins over an allowing one), then the package, then the most specific namespace. Every answer to a build says
which rule decided, so a developer can see why a build was stopped.

Every decision needs a **reason**: blocking, allowing or unblocking, adding or removing a rule, an exception for a
vulnerability and importing decisions. Without one nothing is saved. The reason is in **History** with who made the
change and when, and the reason for a blocked package is also in the answer to the build.

### Reviewing what is new

1. On **Overview**, open *Newest unreviewed*, or on **Dependencies** tick *new*.
2. Open a package to see its versions, known vulnerabilities, the projects that use it and its history.
3. Choose **Approve** or **Block**, with a reason. The reason is shown to everyone and in build results.

To decide on many at once, tick them in the **Dependencies** list and choose **Allow selected** or
**Block selected**.

### Block a version that is in use

The **Versions in use** column on **Dependencies** shows the versions the projects use right now, newest first,
with the number of projects after each one. A blocked version is red, and a version with known vulnerabilities has
an orange edge. Click the versions to unfold them: each version with its status, vulnerabilities and the projects
that use it, and **Block this version** (or **Unblock**) right in the list. The reason in the field above the list
is saved with the decision. On a package's page the **Used in** column shows the same for every version, and the
ones no project uses any more come last, greyed out.

When a version is blocked but its package isn't (a version rule, a range or a vulnerability), **1 version
blocked** shows under the package's status and on its namespace's row. The namespace row also shows the rule that
applies to it, even when the rule is higher up (for example *rule on org.apache*).

![Dependencies: the versions of log4j-api unfolded, with the projects that use them and the Block this version button](../images/packages-versions.png)

![A package: the decision, a blocked version range, the projects using it, and the versions with licence and vulnerabilities](../images/package.png)

### Adding a rule before a package is seen

On **Rules**, under *Block or allow*:

1. Choose the type (maven, npm, pypi, ...) and whether it is a namespace or a package.
2. Start typing the name. SBOMinator suggests namespaces and packages it already knows.
3. Optionally give versions, for example `<2.17.1`. Leave it empty for all versions.
4. Give a reason, and choose **Block** or **Allow**.

Rules are removed from the same page. On a package page you can also add version ranges and allow or block a
single version.

**From Dependencies.** The **Block or allow…** link on a namespace, a package or (among the unfolded versions, as
**Range…**) a version opens the form above already filled in. When you click **Block** or **Allow** you come back
to the list with the same filters.

**Block a namespace but let some versions of one package in.** Block the namespace, for example
`org.apache.logging.log4j`. Then allow the package with the versions filled in, for example
`org.apache.logging.log4j/log4j-api` and `>=2.17.1`. Those versions pass; other versions of the package and every
other package in the namespace stay blocked. Leave the versions empty to let every version of the package in.

![Rules: the form to block or allow, namespace rules and package decisions](../images/rules.png)

### In-house code

Mark your own organisation's namespaces as in-house on the **Namespaces** page (**Mark … as in-house**). In-house
packages are not shown as new, and the *origin* filter tells them apart from third-party packages.

## 5. Vulnerabilities

Known vulnerabilities from OSV are shown on each version, with severity and CVSS score, and summed up on
**Overview**. By default they are only shown: SBOMinator does not stop builds because of them. An administrator
can turn on blocking from a severity or CVSS score.

When blocking is on, the security role can **accept one vulnerability** under *Accepted vulnerabilities* on the
package page, for one version or every version of the package. Pick the vulnerability, give a reason and, if you
like, an end date. The vulnerability then doesn't block, but other vulnerabilities in the same version still do,
and it blocks again the day after the end date. An accepted vulnerability is shown struck through, and in the API's
answer it has `accepted` with the reason. Allowing the whole version with a version rule instead also covers
vulnerabilities found later, so an exception for the vulnerability is usually better.

## 6. Licences (license role)

Licences are read from each SBOM and stored like dependencies, whether the licence policy is on or not.

- **Licences** lists every licence in use, with the number of packages and projects. Click a licence to see every
  project that uses it in its latest SBOM, with the packages and a link to the SBOM, and every package that has a
  version under it. The **Dependencies** list can be filtered by licence, and the package page shows the licence
  of each version.
- An SBOM in a project's history shows the licence of each dependency and which licences came into the project
  with it.
- Licences are written as SPDX ids (`MIT`, `Apache-2.0`). Common names such as "Apache License, Version 2.0" are
  translated.
- A dependency with no licence, or one that can't be read, gets the licence `unknown`.

The **licence policy** is off by default. Before turning it on, look at the overview on the **Licences** page:
every licence in use, how many packages and projects use it, and which builds would be blocked.

![Licences: with the policy off it shows which projects would be blocked, and every licence in use](../images/licenses.png)

With the policy on, licences work the opposite way to dependencies:

- **A licence is approved only when someone has approved it.** A licence nobody has approved stops the build.
- Approve a licence **for all projects**, or **for a project path** and everything under it (`acme/tools/` covers
  `acme/tools/cli`). The most specific rule wins, so a licence approved for all can be withdrawn for one path.
- Approve on **Licences** under *Approve a licence*: the licence, a project path (empty for all projects) and a
  note, such as the agreement's ticket number. *Not approved here* takes an approval back for a path. **Remove**
  deletes a rule.
- Each licence in an expression is judged on its own. `MIT OR GPL-3.0` passes only if both are approved.
- `unknown` is approved like any other licence.
- No dependency decision overrides the policy: an allowed package with a licence that is not approved is still
  blocked. If legal has made a separate agreement, approve the licence for the projects it covers.

## 7. Projects and history

A **project** is the path a build sends with its SBOM, for example `acme/payments/api`. Its page shows the
dependencies of its latest SBOM, filterable like the Dependencies list, and its SBOM history: each SBOM with its
branch, commit and a link to the pipeline. Open one to see its dependencies at the time and what changed since the
SBOM before it on the same branch.

**History** lists every decision and administrative change with who, when and the reason.

![A project: the dependencies in the latest SBOM with status and vulnerabilities](../images/project.png)

![An SBOM in the history: what changed since the previous SBOM on the same branch, and the dependencies at the time](../images/submission.png)

## 8. Notifications

Security staff are told about new dependencies, projects that become blocked, new vulnerabilities and decisions;
licence reviewers about licence decisions and about projects that start using a licence not approved for them. Notices go to the channels an administrator has set up (Slack,
Teams, email or webhook). You can also get them yourself by email: under **Account**, *Email notifications*.
The read role gets no notices.

## 9. Checking from your own machine

Developers can check a project's dependencies before pushing, without an API key:

```sh
curl -s -X POST --data-binary @bom.json "https://sbominator.example.com/api/v1/check?project=acme/payments/api" | jq
```

The answer lists each dependency with its status, the reason and the licence, and stores nothing. `project` is
optional and only needed for the project's licence rules to apply. The
[README](README.md#api) shows every API call, and how to call SBOMinator from GitHub Actions, GitLab CI and
Jenkins.
