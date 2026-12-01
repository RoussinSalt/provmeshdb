from __future__ import annotations

import math
import random


Vector = tuple[float, float, float]


def minmax_normalize(points: list[Vector]) -> list[Vector]:
    if not points:
        return []
    mins = [min(point[i] for point in points) for i in range(3)]
    maxs = [max(point[i] for point in points) for i in range(3)]
    output: list[Vector] = []
    for point in points:
        values = []
        for i in range(3):
            span = maxs[i] - mins[i]
            values.append(0.0 if span <= 1e-15 else (point[i] - mins[i]) / span)
        output.append((values[0], values[1], values[2]))
    return output


def kmeans_pp_2(
    points: list[Vector],
    *,
    n_init: int,
    max_iter: int,
    seed: int,
) -> list[int]:
    if len(points) < 2:
        return [0 for _ in points]
    best_labels: list[int] | None = None
    best_inertia = float("inf")
    rng = random.Random(seed)
    for _ in range(max(1, n_init)):
        centers = _initial_centers(points, rng)
        labels = [0 for _ in points]
        for _iteration in range(max_iter):
            new_labels = [_nearest(point, centers) for point in points]
            if new_labels == labels and _iteration > 0:
                break
            labels = new_labels
            centers = _recompute_centers(points, labels, rng)
        inertia = _inertia(points, labels, centers)
        if inertia < best_inertia:
            best_inertia = inertia
            best_labels = labels[:]
    return best_labels if best_labels is not None else [0 for _ in points]


def lda_projection(points: list[Vector], labels: list[int], regularization: float) -> Vector:
    if len(points) != len(labels):
        raise ValueError("points and labels must have the same length")
    groups = [[point for point, label in zip(points, labels, strict=True) if label == group] for group in (0, 1)]
    if not groups[0] or not groups[1]:
        return (1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0)
    mu0 = _mean(groups[0])
    mu1 = _mean(groups[1])
    sw = [[0.0 for _ in range(3)] for _ in range(3)]
    for group, mu in ((groups[0], mu0), (groups[1], mu1)):
        for point in group:
            diff = [point[i] - mu[i] for i in range(3)]
            for row in range(3):
                for col in range(3):
                    sw[row][col] += diff[row] * diff[col]
    for i in range(3):
        sw[i][i] += regularization
    delta = [mu0[i] - mu1[i] for i in range(3)]
    try:
        solution = _solve_3x3(sw, delta)
    except ZeroDivisionError:
        return (1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0)
    norm = math.sqrt(sum(value * value for value in solution))
    if norm <= 1e-15:
        return (1.0 / 3.0, 1.0 / 3.0, 1.0 / 3.0)
    return (solution[0] / norm, solution[1] / norm, solution[2] / norm)


def dot(left: Vector, right: Vector) -> float:
    return left[0] * right[0] + left[1] * right[1] + left[2] * right[2]


def orient_projection_to_small_cluster(
    projection: Vector,
    points: list[Vector],
    labels: list[int],
) -> Vector:
    counts = {0: labels.count(0), 1: labels.count(1)}
    if counts[0] == 0 or counts[1] == 0:
        return projection
    small = 0 if counts[0] <= counts[1] else 1
    large = 1 - small
    small_avg = sum(dot(projection, point) for point, label in zip(points, labels, strict=True) if label == small) / counts[small]
    large_avg = sum(dot(projection, point) for point, label in zip(points, labels, strict=True) if label == large) / counts[large]
    if small_avg < large_avg:
        return (-projection[0], -projection[1], -projection[2])
    return projection


def _initial_centers(points: list[Vector], rng: random.Random) -> list[Vector]:
    first = points[rng.randrange(len(points))]
    distances = [_distance2(point, first) for point in points]
    total = sum(distances)
    if total <= 1e-15:
        second = points[rng.randrange(len(points))]
    else:
        mark = rng.random() * total
        running = 0.0
        second = points[-1]
        for point, distance in zip(points, distances, strict=True):
            running += distance
            if running >= mark:
                second = point
                break
    return [first, second]


def _nearest(point: Vector, centers: list[Vector]) -> int:
    distances = [_distance2(point, center) for center in centers]
    return 0 if distances[0] <= distances[1] else 1


def _recompute_centers(points: list[Vector], labels: list[int], rng: random.Random) -> list[Vector]:
    centers: list[Vector] = []
    for label in (0, 1):
        group = [point for point, point_label in zip(points, labels, strict=True) if point_label == label]
        centers.append(_mean(group) if group else points[rng.randrange(len(points))])
    return centers


def _inertia(points: list[Vector], labels: list[int], centers: list[Vector]) -> float:
    return sum(_distance2(point, centers[label]) for point, label in zip(points, labels, strict=True))


def _distance2(left: Vector, right: Vector) -> float:
    return sum((left[i] - right[i]) ** 2 for i in range(3))


def _mean(points: list[Vector]) -> Vector:
    if not points:
        return (0.0, 0.0, 0.0)
    scale = 1.0 / len(points)
    return (
        sum(point[0] for point in points) * scale,
        sum(point[1] for point in points) * scale,
        sum(point[2] for point in points) * scale,
    )


def _solve_3x3(matrix: list[list[float]], vector: list[float]) -> list[float]:
    aug = [row[:] + [value] for row, value in zip(matrix, vector, strict=True)]
    for col in range(3):
        pivot = max(range(col, 3), key=lambda row: abs(aug[row][col]))
        if abs(aug[pivot][col]) <= 1e-15:
            raise ZeroDivisionError("singular matrix")
        if pivot != col:
            aug[col], aug[pivot] = aug[pivot], aug[col]
        pivot_value = aug[col][col]
        for j in range(col, 4):
            aug[col][j] /= pivot_value
        for row in range(3):
            if row == col:
                continue
            factor = aug[row][col]
            for j in range(col, 4):
                aug[row][j] -= factor * aug[col][j]
    return [aug[i][3] for i in range(3)]
