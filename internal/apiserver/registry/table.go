/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package registry

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/registry/rest"
)

// Column is a column of a kind's table, after its name.
type Column struct {
	// Definition describes the column to kubectl.
	Definition metav1.TableColumnDefinition
	// Cell returns the column's cell for obj, an object of the kind, as of now; nil: <none>.
	Cell func(obj runtime.Object, now time.Time) any
}

// StringColumn describes a column of strings, for Column.Definition.
func StringColumn(name, description string) metav1.TableColumnDefinition {
	return metav1.TableColumnDefinition{Name: name, Type: "string", Description: description}
}

// tableConvertor is the TableConvertor of a kind with columns: its objects' names first, as the default table has
// them, then the columns, for one object or for a list.
type tableConvertor struct {
	columns []Column
	now     func() time.Time
}

func (c tableConvertor) ConvertToTable(_ context.Context, object runtime.Object, options runtime.Object) (*metav1.Table, error) {
	var table metav1.Table
	now := c.now()
	row := func(obj runtime.Object) error {
		m, err := meta.Accessor(obj)
		if err != nil {
			return err
		}
		cells := []any{m.GetName()}
		for _, col := range c.columns {
			var cell any
			if col.Cell != nil {
				cell = col.Cell(obj, now)
			}
			cells = append(cells, cell)
		}
		table.Rows = append(table.Rows, metav1.TableRow{Cells: cells, Object: runtime.RawExtension{Object: obj}})
		return nil
	}
	if meta.IsListType(object) {
		if err := meta.EachListItem(object, row); err != nil {
			return nil, err
		}
	} else if err := row(object); err != nil {
		return nil, err
	}
	if l, err := meta.ListAccessor(object); err == nil {
		table.ResourceVersion, table.Continue, table.RemainingItemCount = l.GetResourceVersion(), l.GetContinue(), l.GetRemainingItemCount()
	} else if m, err := meta.CommonAccessor(object); err == nil {
		table.ResourceVersion = m.GetResourceVersion()
	}
	if opt, ok := options.(*metav1.TableOptions); !ok || !opt.NoHeaders {
		table.ColumnDefinitions = []metav1.TableColumnDefinition{{
			Name: "Name", Type: "string", Format: "name", Description: metav1.ObjectMeta{}.SwaggerDoc()["name"],
		}}
		for _, col := range c.columns {
			table.ColumnDefinitions = append(table.ColumnDefinitions, col.Definition)
		}
	}
	return &table, nil
}

// tableOf returns k's table convertor: the default one for a kind without columns.
func tableOf(k Kind) rest.TableConvertor {
	if k.Columns == nil {
		return rest.NewDefaultTableConvertor(k.Resource)
	}
	return NewTableConvertor(k.Columns)
}

// NewTableConvertor returns the table convertor of a kind with columns, for a storage of its own.
func NewTableConvertor(columns []Column) rest.TableConvertor {
	return tableConvertor{columns: columns, now: time.Now}
}
