import numpy as np


KEYS = {"session_id", "employee_id", "local_date", "cutoff"}


def numeric(sessions, columns):
    matrix = sessions.loc[:, columns].astype(float).replace([np.inf, -np.inf], np.nan)
    for column in columns:
        if column.endswith("_bytes"):
            values = matrix[column]
            matrix[column] = np.sign(values) * np.log1p(np.abs(values))
    return matrix


def fit(sessions):
    columns = sorted(set(sessions.columns) - KEYS)
    matrix = numeric(sessions, columns)
    return {"columns": columns, "training_medians": matrix.median().fillna(0).to_dict(),
            "byte_transformation": "signed_log1p"}


def transform(sessions, schema):
    if set(sessions.columns) - KEYS != set(schema["columns"]):
        raise ValueError("Feature sets differ between the training and testing datasets.")
    matrix = numeric(sessions, schema["columns"]).fillna(schema["training_medians"])
    if not np.isfinite(matrix.to_numpy()).all():
        raise ValueError("The numerical feature matrix contains nonfinite values.")
    return matrix
