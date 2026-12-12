/-
A phase examines a finite path in priority order. A pass certifies no action.
An unacknowledged action may already have committed. This is a specification
of the router, conditional on the outcomes supplied by the adapters.
-/
namespace HyprNav

inductive Reply (α : Type) where
  | pass
  | refuse
  | done (target : α)
  | lost (target : α) (committed : Bool)

open Reply
variable {α : Type}

def choose (x y : Reply α) : Reply α :=
  match x with
  | pass => y
  | _ => x

def run (path : List (Reply α)) := path.foldr choose pass

theorem associative (x y z : Reply α) : choose (choose x y) z = choose x (choose y z) := by
  cases x <;> rfl

-- Flattening a delegated subtree preserves the result even at a remote boundary.
theorem compose (xs ys : List (Reply α)) :
    run (xs ++ ys) = choose (run xs) (run ys) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    change choose x (run (xs ++ ys)) = choose (choose x (run xs)) (run ys)
    rw [ih, associative]

theorem first_decisive (xs ys : List (Reply α)) (x : Reply α)
    (h : ∀ y ∈ xs, y = pass) (acts : x ≠ pass) :
    run (xs ++ x :: ys) = x := by
  induction xs with
  | nil => cases x <;> first | rfl | contradiction
  | cons y ys ih =>
    rw [h y (by simp)]
    exact ih (fun z hz => h z (by simp [hz]))

def effect : Reply α → List α
  | done a | lost a true => [a]
  | _ => []

-- Record what really happened, independently of the chosen reply.
def effects : List (Reply α) → List α
  | [] => []
  | x :: xs => effect x ++ (if let pass := x then effects xs else [])

theorem exact (xs : List (Reply α)) : effects xs = effect (run xs) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases x with
    | pass => exact ih
    | lost _ b => cases b <;> rfl
    | _ => rfl

theorem contained (allowed : α → Prop) (xs : List (Reply α))
    (locality : ∀ x ∈ xs, ∀ a ∈ effect x, allowed a) :
    ∀ a ∈ effects xs, allowed a := by
  induction xs with
  | nil => simp [effects]
  | cons x xs ih =>
    have here := locality x (by simp)
    have later := ih (fun y hy => locality y (by simp [hy]))
    cases x with
    | pass => exact later
    | lost _ b => cases b <;> exact here
    | _ => exact here

theorem close_bound (xs : List (Reply α)) : (effects xs).length ≤ 1 := by
  rw [exact]
  cases run xs with
  | lost _ b => cases b <;> simp [effect]
  | _ => simp [effect]

theorem lost_ack (a : α) (committed : Bool) (parents : List (Reply α)) :
    effects (lost a committed :: parents) = if committed then [a] else [] := by
  cases committed <;> rfl

theorem pass_is_empty (xs : List (Reply α)) (h : run xs = pass) : effects xs = [] := by
  rw [exact, h]
  rfl

-- Entry is a second phase, only after an acknowledged move. A pass on
-- entry cannot undo the move or resume the search for an outer neighbour.
def navigate (xs : List (Reply α)) (entry : α → List (Reply α)) :=
  effects xs ++ match run xs with
  | done a => effects (entry a)
  | _ => []

theorem navigation_bound (xs : List (Reply α)) (entry : α → List (Reply α)) :
    (navigate xs entry).length ≤ 2 := by
  unfold navigate
  rw [List.length_append]
  refine Nat.add_le_add (close_bound xs) (show _ ≤ 1 from ?_)
  cases run xs <;> first | exact close_bound _ | exact Nat.zero_le _

-- A focus history can return to the same address. Every nonempty history
-- still invalidates its old epoch.
theorem no_aba (epoch : Nat) (changes : List α) (h : changes ≠ []) :
    epoch + changes.length ≠ epoch := by
  cases changes with
  | nil => contradiction
  | cons _ _ => simp

#print axioms compose
#print axioms first_decisive
#print axioms contained
#print axioms lost_ack
#print axioms pass_is_empty
#print axioms navigation_bound
#print axioms no_aba
end HyprNav
