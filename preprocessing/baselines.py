from dataclasses import dataclass

SESSION_METRICS = ("login_hour", "activity_events", "duration_seconds", "unique_files",
                   "confidential_files", "external_outbound_bytes", "total_outbound_bytes", "attachment_bytes")
DAILY_METRICS = ("sessions", "successful_logins", "external_transfers", "external_outbound_bytes",
                 "total_outbound_bytes", "confidential_files", "attachment_bytes")


def identity(employee):
    return (employee["email"], employee["department"], employee["display_name"])


def distribution(series):
    quartiles = series.quantile([.25, .5, .75, .95, .99])
    return {"n": len(series), "median": float(quartiles[.5]), "iqr": float(quartiles[.75] - quartiles[.25]),
            "p95": float(quartiles[.95]), "p99": float(quartiles[.99])}


def profile(sessions, days):
    return {
        "sessions": {metric: distribution(sessions.loc[sessions["login_hour_observed"].ne(0), metric]
                                          if metric == "login_hour" else sessions[metric])
                     for metric in SESSION_METRICS
                     if metric != "login_hour" or sessions["login_hour_observed"].any()},
        "daily": {metric: distribution(days[metric]) for metric in DAILY_METRICS},
    }


@dataclass
class Baselines:
    employee: dict
    department: dict
    population: dict
    minimum: int

    def lookup(self, employee, metric):
        specific = self.employee.get(employee["employee_id"])
        department = self.department.get(employee["department"])
        if specific and tuple(specific["identity"]) == identity(employee):
            stat = specific["sessions"].get(metric)
            if stat and stat["n"] >= self.minimum:
                return stat, "employee"
        if department:
            stat = department["sessions"].get(metric)
            if stat and stat["n"] >= self.minimum:
                return stat, "department"
        return self.population["sessions"].get(metric), "population"

    def apply(self, sessions, employees):
        for metric in SESSION_METRICS:
            values = []
            for row in sessions.itertuples(index=False):
                reference, _ = self.lookup(employees[row.employee_id], metric)
                if not reference or (metric == "login_hour" and not row.login_hour_observed):
                    values.append(0)
                    continue
                value = getattr(row, metric)
                spread = reference["iqr"]
                values.append((value - reference["median"]) / spread if spread else 0)
            sessions[f"baseline_{metric}_iqr_deviation"] = values
        return sessions


def fit_baselines(sessions, days, employees, minimum):
    departments = {key: employee["department"] for key, employee in employees.items()}
    session_groups = sessions["employee_id"].map(departments)
    day_groups = days["employee_id"].map(departments)
    staff = {employee_id: dict(profile(group, days[days["employee_id"].eq(employee_id)]),
                               identity=identity(employees[employee_id]))
             for employee_id, group in sessions.groupby("employee_id")}
    grouped = {department: profile(group, days[day_groups.eq(department)])
               for department, group in sessions.groupby(session_groups)}
    return Baselines(staff, grouped, profile(sessions, days), minimum)
